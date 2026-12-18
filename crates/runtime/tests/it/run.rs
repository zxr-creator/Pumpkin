//! Preparing a run through the library's entry point, [`Run`]: its record begun, or its
//! workflow refused. Reading back a record that holds a log written by hand ([`Record`]).

#![expect(
    clippy::unwrap_used,
    reason = "a test helper fails the test that calls it"
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs::{self, File, Permissions, TryLockError};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use expect_test::{Expect, expect};
use placement::{ByProvider, Placed};
use provider::{Provider, Ready};
use route::{Headers, Key, Serving, UpstreamUrl};
use runtime::{ModelRoutes, Record, Recorded, Run, System, new_id};
use schema::ir::{self, Api, ModelName, Name};
use schema::workflow::{ByRole, Workflow};
use serde_json::Value;
use stdx::process::Environment;
use test_support::{TestDir, files, unrouted, workflow};

use crate::sim::Sim;

/// Prepares each IR at its time, in seconds from the Unix epoch, in a runs directory of its own,
/// with an upstream that serves each model it names, if it names any, as started with the args
/// `--config /pumpkin.toml` from one source, `//task.star`, and checks what becomes of each:
/// whether the run is prepared, named by its id, or how it is refused; and its record, if it has
/// one: its name, its files, and what they hold, with the build it names shown as `<this build>` if
/// it is this one, as [`Record::other_build`] says. Each is [placed](placed) on the simulated
/// provider.
#[expect(
    clippy::too_many_lines,
    reason = "most of it says what each record holds"
)]
fn check(
    cases: impl IntoIterator<Item = (i64, Value, Option<&'static [&'static str]>)>,
    expect: &Expect,
) {
    let runs = TestDir::new();
    let args = ["--config".to_owned(), "/pumpkin.toml".to_owned()];
    let unpriced = BTreeMap::new();
    let sources = BTreeMap::from([(ir::Label::parse("//task.star").unwrap(), String::new())]);
    let mut lines = Vec::new();
    for (index, (seconds, value, served)) in cases.into_iter().enumerate() {
        let ir: ir::Workflow = serde_json::from_value(value).unwrap();
        let dir = runs.path().join(index.to_string());
        let from_epoch = Duration::from_secs(seconds.unsigned_abs());
        let now = if seconds < 0 {
            UNIX_EPOCH - from_epoch
        } else {
            UNIX_EPOCH + from_epoch
        };
        let url = "http://127.0.0.1:9/responses";
        let sim = Sim::new();
        let prepared = new_id(now).and_then(|id| {
            let placed = placed(&ir, sim.ready())?;
            let servings = &agent_servings(placed.workflow(), runs.path(), url, served);
            let on = providers_of(&placed, |_| &sim);
            let recorded = Recorded {
                args: &args,
                prices: &unpriced,
                sources: &sources,
            };
            let budgets = runtime::budgets(placed.workflow(), &unpriced)?;
            let models = ModelRoutes { servings, budgets };
            Run::prepare(&System, placed, on, &dir, id, models, recorded)
        });
        let record = fs::read_dir(&dir)
            .ok()
            .and_then(|mut entries| entries.next());
        let Some(record) = record.map(|entry| entry.unwrap().path()) else {
            let made = dir.exists();
            lines.push(format!(
                "refused: {}; runs directory made: {made}",
                prepared.err().unwrap()
            ));
            continue;
        };
        let name = record.file_name().unwrap().to_str().unwrap();
        match prepared {
            Ok(run) => {
                let named = run.id() == name && run.dir() == record;
                lines.push(format!("prepared, named by its id: {named}"));
                let pid = File::open(record.join("driver.pid")).unwrap();
                let held = matches!(pid.try_lock_shared(), Err(TryLockError::WouldBlock));
                lines.push(format!("driver.pid is locked: {held}"));
                let pid = fs::read_to_string(record.join("driver.pid")).unwrap();
                let ours = pid == format!("{}\n", std::process::id());
                lines.push(format!("driver.pid holds this process's id: {ours}"));
            }
            Err(reason) => lines.push(format!("refused: {reason}")),
        }
        let files = files(&record).join(", ");
        lines.push(format!("{}: {files}", id_form(name)));
        let kept = fs::read_to_string(record.join("ir.json")).unwrap();
        let encoded = Workflow::parse(&ir).map(|workflow| runtime::ir_json(&workflow));
        lines.push(format!("ir.json is the IR: {}", encoded.ok() == Some(kept)));
        let version = fs::read_to_string(record.join("record.json")).unwrap();
        let mut version: Value = serde_json::from_str(&version).unwrap();
        if Record::open(&record).unwrap().other_build().is_none() {
            version["pumpkin"] = "<this build>".into();
        }
        lines.push(format!("record.json: {version}"));
        let outcome = record.join("outcome.json");
        if outcome.exists() {
            let outcome = fs::read_to_string(outcome).unwrap();
            lines.push(format!("outcome.json: {}", compact(&outcome)));
        }
    }
    expect.assert_eq(&lines.join("\n"));
}

/// The name of the one provider that [`placed`] places a workflow's roles on.
pub(crate) const PROVIDER: &str = "simulated";

/// `ir`, parsed and placed on one provider, [`PROVIDER`], that declares `ready` would
/// ([`placed_on`]).
pub(crate) fn placed(ir: &ir::Workflow, ready: &Ready) -> Result<Placed, String> {
    placed_on(ir, &BTreeMap::from([(PROVIDER, ready)]))
}

/// `ir`, parsed and placed on `providers`, each by its name with what it declares, in the classes
/// they offer, as a run places it.
pub(crate) fn placed_on(
    ir: &ir::Workflow,
    providers: &BTreeMap<&str, &Ready>,
) -> Result<Placed, String> {
    let offered: BTreeMap<Name, &Ready> = (providers.iter())
        .map(|(provider, ready)| (Name::try_from((*provider).to_owned()).unwrap(), *ready))
        .collect();
    let workflow = Workflow::parse(ir).map_err(|errors| errors.to_string())?;
    let placed = placement::place(workflow, offered, |ready| {
        placement::Offer::declared(&ready.classes)
    });
    let (placed, _) = placed.map_err(|errors| errors.to_string())?;
    Ok(placed)
}

/// Each provider that `placed` places a role on, as `provider` names it, as a run is prepared on
/// them.
pub(crate) fn providers_of<'p>(
    placed: &Placed,
    provider: impl Fn(&Name) -> &'p dyn Provider,
) -> ByProvider<&'p dyn Provider> {
    let Ok(providers) = placed.by_provider(|name| Ok::<_, Infallible>(provider(name)));
    providers
}

/// How a run of `workflow` serves its agent's route alone, through the upstream that [`serving`]
/// gives for `models`, if any are given.
fn agent_servings(
    workflow: &Workflow,
    dir: &Path,
    url: &str,
    models: Option<&[&str]>,
) -> ByRole<Vec<Serving>> {
    let agent = workflow.agents().next().unwrap().id.role();
    let servings = workflow.by_role(|(role, _)| {
        let served = models.filter(|_| role == agent).into_iter();
        Ok::<_, Infallible>(served.map(|models| serving(dir, url, models)).collect())
    });
    let Ok(servings) = servings;
    servings
}

/// The upstream `stand-in` at `url`, whose key is in a file in `dir`, which serves each of
/// `models` under the name `vendor/<model>` through the Responses API.
pub(crate) fn serving(dir: &Path, url: &str, models: &[&str]) -> Serving {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("key"), "sk-test\n").unwrap();
    let url = UpstreamUrl::try_from(url.to_owned()).unwrap();
    let key = Key::read(&dir.join("key")).unwrap();
    let model = |name: String| ModelName::try_from(name).unwrap();
    let models = models
        .iter()
        .map(|name| (model((*name).to_owned()), model(format!("vendor/{name}"))));
    Serving {
        name: Name::try_from("stand-in".to_owned()).unwrap(),
        api: Api::Responses,
        url,
        key,
        auth: route::Auth::Key,
        read_idle: route::ReadIdle::default(),
        models: models.collect(),
        headers: Headers::default(),
    }
}

#[test]
fn build() {
    let version = env!("CARGO_PKG_VERSION");
    // The build script's rule: the tree is a git checkout of Pumpkin's repository if its root
    // holds `.git`.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if root.join(".git").exists() {
        // A checkout, as ci always runs in: the commit HEAD is at, as git gives it. A commit
        // since the build moves HEAD, whose ref the build script watches, so cargo builds again
        // before it runs this.
        // Not git's own variables, such as the `GIT_DIR` that `git rebase --exec` sets.
        let mut git = stdx::process::command("git", Environment::Only(&["PATH", "HOME"]));
        git.arg("-C").arg(&root);
        let output = git
            .args(["log", "--max-count=1", "--date=short", "--format=%H %cd"])
            .output()
            .unwrap();
        assert!(output.status.success(), "git names HEAD's commit");
        let text = String::from_utf8(output.stdout).unwrap();
        let (hash, date) = text.trim().split_once(' ').unwrap();
        let named = format!("{version} ({} {date})", &hash[..9]);
        assert_eq!(
            runtime::BUILD.to_string(),
            named,
            "the build names HEAD's commit"
        );
    } else {
        // No checkout, as in a source archive: no commit.
        assert_eq!(
            runtime::BUILD.to_string(),
            version,
            "the build names no commit"
        );
    }
}

// The agent and the trainer run at once, and the final call's target after, so `wide` needs 1100
// CPUs at once, more than the provider holds, though each role fits its class.
#[test]
fn prepare() {
    let (ir, no_route) = (workflow(), unrouted());
    let mut wide = no_route.clone();
    for (role, cpu_millis) in [(0, 1_000_000), (1, 100_000), (2, 1_000_000)] {
        wide["roles"][role]["needs"]["cpu_millis"] = cpu_millis.into();
    }
    check(
        [
            // A leap day's first second, a year's last, and 2100's first of March, which follows
            // its 28th of February, as 2100 isn't a leap year.
            (1_709_164_800, no_route.clone(), None),
            (1_767_225_599, ir.clone(), None),
            (1_767_225_599, ir.clone(), Some(&["gpt-6-sol"][..])),
            (1_767_225_599, ir, Some(&["gpt-6-sol", "gpt-6-astra"][..])),
            (4_107_542_400, no_route.clone(), None),
            (-1, no_route, None),
            (1_767_225_599, wide, None),
        ],
        &expect![[r#"
            prepared, named by its id: true
            driver.pid is locked: true
            driver.pid holds this process's id: true
            20240229-000000-hhhhhhhh: driver.log, driver.pid, ir.json, record.json, sources/task/task.star
            ir.json is the IR: true
            record.json: {"args":["--config","/pumpkin.toml"],"pumpkin":"<this build>","record_version":"pumpkin.record/v1"}
            refused: `agent` has a model route, but no upstream serves its `responses` entry: give one, or remove the `egress.model` of `agent`'s runtime to run without one; runs directory made: false
            refused: `agent`'s model route allows `gpt-6-astra`, which its upstream doesn't serve: give an upstream that serves every model the route allows; runs directory made: false
            prepared, named by its id: true
            driver.pid is locked: true
            driver.pid holds this process's id: true
            20251231-235959-hhhhhhhh: driver.log, driver.pid, ir.json, record.json, sources/task/task.star
            ir.json is the IR: true
            record.json: {"args":["--config","/pumpkin.toml"],"pumpkin":"<this build>","record_version":"pumpkin.record/v1"}
            prepared, named by its id: true
            driver.pid is locked: true
            driver.pid holds this process's id: true
            21000301-000000-hhhhhhhh: driver.log, driver.pid, ir.json, record.json, sources/task/task.star
            ir.json is the IR: true
            record.json: {"args":["--config","/pumpkin.toml"],"pumpkin":"<this build>","record_version":"pumpkin.record/v1"}
            refused: the clock reads before 1970-01-01: set the system clock; runs directory made: false
            refused: reserving on provider `simulated`: the run needs 1100 simulated CPUs, and 0 of the 1024 are held: run it once others end; runs directory made: false"#]],
    );
}

/// What becomes of a run of [`unrouted`], prepared into `runs`, below `dir`: the record it is begun
/// in, or why it is refused; `dir` is shown as `<dir>`.
fn prepared_in(dir: &Path, runs: &str) -> String {
    let ir: ir::Workflow = serde_json::from_value(unrouted()).unwrap();
    let sim = Sim::new();
    let placed = placed(&ir, sim.ready()).unwrap();
    let on = providers_of(&placed, |_| &sim);
    let (args, unpriced, sources) = (Vec::new(), BTreeMap::new(), BTreeMap::new());
    let recorded = Recorded {
        args: &args,
        prices: &unpriced,
        sources: &sources,
    };
    let servings = agent_servings(placed.workflow(), dir, "http://127.0.0.1:9", None);
    let budgets = runtime::budgets(placed.workflow(), &unpriced).unwrap();
    let models = ModelRoutes {
        servings: &servings,
        budgets,
    };
    let id = new_id(UNIX_EPOCH + Duration::from_secs(1_767_225_599)).unwrap();
    let prepared = Run::prepare(&System, placed, on, &dir.join(runs), id, models, recorded);
    let shown = match prepared {
        Ok(run) => format!(
            "{runs}: begun in {}/<id>",
            run.dir().parent().unwrap().display()
        ),
        Err(reason) => format!("{runs}: refused: {reason}"),
    };
    shown.replace(&dir.display().to_string(), "<dir>")
}

// A directory on the way to the record that another user may write lets them rename the record,
// or one above it, and put one of their own in its place; a sticky one, as `/tmp` is, doesn't.
#[test]
fn refuses_runs_below_a_directory_another_may_write() {
    let scratch = TestDir::new();
    let dir = fs::canonicalize(scratch.path()).unwrap();
    // A temporary directory may be setgid, or its mode follow a umask such as 002.
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    let dirs = [
        ("shared", 0o757),
        ("shared/sealed", 0o555),
        ("sticky", 0o1777),
        ("own", 0o755),
        ("grouped", 0o775),
    ];
    for (name, mode) in dirs {
        fs::create_dir(dir.join(name)).unwrap();
        fs::set_permissions(dir.join(name), Permissions::from_mode(mode)).unwrap();
    }
    symlink("own", dir.join("link")).unwrap();
    let cases = ["shared/runs", "shared/sealed", "sticky/runs", "link/runs"];
    let mut lines: Vec<String> = cases.map(|runs| prepared_in(&dir, runs)).into();
    for runs in ["shared/runs", "shared/sealed"] {
        let left = fs::read_dir(dir.join(runs)).map_or(0, Iterator::count);
        lines.push(format!("records left in {runs}: {left}"));
    }
    expect![[r#"
        shared/runs: refused: `<dir>/shared` is writable by others: expected a directory that only its owner, or a group that holds only this process's user, may write, or a sticky one, as `chmod o-w <dir>/shared` makes it
        shared/sealed: refused: `<dir>/shared` is writable by others: expected a directory that only its owner, or a group that holds only this process's user, may write, or a sticky one, as `chmod o-w <dir>/shared` makes it
        sticky/runs: begun in <dir>/sticky/runs/<id>
        link/runs: begun in <dir>/own/runs/<id>
        records left in shared/runs: 0
        records left in shared/sealed: 0"#]].assert_eq(&lines.join("\n"));
    // Writable by its group, which is refused unless that group holds this process's user alone.
    let grouped = prepared_in(&dir, "grouped/runs");
    if is_private_group(&dir.join("grouped")) {
        assert_eq!(grouped, "grouped/runs: begun in <dir>/grouped/runs/<id>");
    } else {
        let refused = "grouped/runs: refused: `<dir>/grouped` is writable by its group:";
        assert!(grouped.starts_with(refused), "{grouped}");
    }
}

/// Whether the group of `dir` is the private group of its owner, the test's user, by
/// `/etc/passwd` and `/etc/group`: that user's primary group and no other user's, which
/// `/etc/group` lists with no member but that user.
fn is_private_group(dir: &Path) -> bool {
    // Field `n` of `entry`: its name first, its id third, and fourth a user's primary group, or
    // a group's members.
    fn field(entry: &[String], n: usize) -> Option<&str> {
        entry.get(n).map(String::as_str)
    }
    let entries = |file| -> Vec<Vec<String>> {
        let text = fs::read_to_string(file).unwrap();
        (text.lines())
            .map(|line| line.split(':').map(str::to_owned).collect())
            .collect()
    };
    let metadata = fs::metadata(dir).unwrap();
    let (uid, gid) = (metadata.uid().to_string(), metadata.gid().to_string());
    let (uid, gid) = (Some(uid.as_str()), Some(gid.as_str()));
    let (users, groups) = (entries("/etc/passwd"), entries("/etc/group"));
    let Some(user) = (users.iter()).find(|user| field(user, 2) == uid) else {
        return false;
    };
    let others = (users.iter()).any(|other| field(other, 2) != uid && field(other, 3) == gid);
    let members: Vec<&str> = (groups.iter())
        .filter(|group| field(group, 2) == gid)
        .map(|group| field(group, 3).unwrap_or(""))
        .collect();
    field(user, 3) == gid
        && !others
        && !members.is_empty()
        && (members.iter().flat_map(|members| members.split(',')))
            .all(|member| member.is_empty() || member == user[0])
}

#[test]
fn reserves_the_leases_of_every_concurrent_target_instance() {
    let mut ir = unrouted();
    ir["deadline_seconds"] = 30.into();
    let roles = ir["roles"].as_array_mut().unwrap();
    let mut peer = roles[0].clone();
    peer["name"] = "peer".into();
    let mut runner = roles[1].clone();
    runner["name"] = "box".into();
    runner["runtime"] = serde_json::json!({"runner":{"cwd":"/work"}});
    let mut session = lease("box");
    session["session"]["instances"] = 64.into();
    roles[1]["runtime"]["target"]["sessions"] = serde_json::json!([session]);
    roles.extend([peer, runner]);

    check(
        [(0, ir, None)],
        &expect![
            "refused: reserving on provider `simulated`: the run needs 1056 simulated CPUs, and 0 of the 1024 are held: run it once others end; runs directory made: false"
        ],
    );
}

// Only what `new_id` writes is minted, not a sign, fewer digits, a leap second or a date that
// doesn't exist, as the prune deletes a directory by its id's time.
#[test]
fn reads_only_ids_it_wrote() {
    let ids = [
        "20240229-000000-hhhhhhhh",
        "20251231-235959",
        "20241301-000000-hhhhhhhh",
        "20230229-000000-hhhhhhhh",
        "20240229-240000-hhhhhhhh",
        "20240229-235960-hhhhhhhh",
        "+0240229-000000-hhhhhhhh",
        "2024022-9000000-hhhhhhhh",
        " 0240229-000000-hhhhhhhh",
        "20240229-00000-hhhhhhhhh",
        "20240229_000000-hhhhhhhh",
        "20240229-0000é0-hhhhhhhh",
        "19691231-235959-hhhhhhhh",
        "20240229-00000",
        "",
    ];
    let shown = ids.map(|id| format!("{id:?}: {:?}", runtime::minted(id)));
    expect![[r#"
        "20240229-000000-hhhhhhhh": Some(1709164800s)
        "20251231-235959": Some(1767225599s)
        "20241301-000000-hhhhhhhh": None
        "20230229-000000-hhhhhhhh": None
        "20240229-240000-hhhhhhhh": None
        "20240229-235960-hhhhhhhh": None
        "+0240229-000000-hhhhhhhh": None
        "2024022-9000000-hhhhhhhh": None
        " 0240229-000000-hhhhhhhh": None
        "20240229-00000-hhhhhhhhh": None
        "20240229_000000-hhhhhhhh": None
        "20240229-0000é0-hhhhhhhh": None
        "19691231-235959-hhhhhhhh": None
        "20240229-00000": None
        "": None"#]]
    .assert_eq(&shown.join("\n"));
}

/// `id` with each hexadecimal digit of its random suffix shown as `h`.
fn id_form(id: &str) -> String {
    let (time, suffix) = id.rsplit_once('-').unwrap();
    let suffix = suffix.replace(|c| matches!(c, '0'..='9' | 'a'..='f'), "h");
    format!("{time}-{suffix}")
}

/// Makes the directory `record`, with the `record.json` of a record that this build reads, and
/// nothing else in it.
pub(crate) fn begin_record(record: &Path) {
    fs::create_dir_all(record).unwrap();
    let version = r#"{"record_version":"pumpkin.record/v1","args":[]}"#;
    fs::write(record.join("record.json"), version).unwrap();
}

#[test]
fn reads_byte_granular_memory_in_record() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let mut ir = workflow();
    ir["roles"][0]["needs"]["memory_bytes"] = 1_048_577.into();
    fs::write(record.join("ir.json"), ir.to_string()).unwrap();
    let old = Record::open(&record).unwrap().ir().unwrap().unwrap();
    assert_eq!(old.roles[0].needs.memory_bytes.get(), 1_048_577);
}

/// Pretty-printed JSON on one line.
pub(crate) fn compact(json: &str) -> String {
    serde_json::from_str::<Value>(json).unwrap().to_string()
}

/// `outcome`, an `outcome.json`, compact, with the times of its usage, how long its sandboxes
/// lasted and were charged for, and busy, which a run on the system's clock takes as it goes, as
/// `<ns>`.
pub(crate) fn compact_outcome(outcome: &str) -> String {
    let mut outcome: Value = serde_json::from_str(outcome).unwrap();
    if let Some(usage) = outcome.get_mut("usage") {
        usage["ran_ns"] = "<ns>".into();
        for sandboxes in usage["sandboxes"].as_array_mut().unwrap() {
            sandboxes["lasted_ns"] = "<ns>".into();
            for key in ["charged_ns", "busy_ns"] {
                if let Some(time) = sandboxes.get_mut(key) {
                    *time = "<ns>".into();
                }
            }
            if let Some(usd) = sandboxes.get_mut("usd") {
                *usd = "<usd>".into();
            }
        }
        if let Some(usd) = usage.get_mut("usd") {
            *usd = "<usd>".into();
        }
    }
    outcome.to_string()
}

// None of the 429, the cut stream, the failing 200, the route's refusal and the bar is good, so the
// first's time stays the last good one's.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "most of it is the log's answers and the snapshot"
)]
fn reads_model_answers() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let answers = [
        r#"{"answer":{"kind":"forwarded"},"model":"m","api":"messages","upstream_status":200}"#,
        r#"{"answer":{"kind":"forwarded"},"model":"m","api":"messages","upstream_status":429}"#,
        r#"{"answer":{"kind":"cut"},"model":"m","api":"messages","upstream_status":200}"#,
        r#"{"answer":{"kind":"forwarded"},"model":"m","api":"messages","upstream_status":200,"failed":{"code":"rate_limit_exceeded"}}"#,
        r#"{"answer":{"kind":"refused","status":502,"message":"m"},"upstream_status":null}"#,
        r#"{"answer":{"kind":"barred","status":400,"message":"m"},"upstream_status":null}"#,
        r#"{"answer":{"kind":"forwarded"},"model":"m","api":"messages","upstream":"u","upstream_status":200,"usage":{"input_tokens":2312,"output_tokens":5,"cached_tokens":2000,"cache_write_tokens":300}}"#,
        // As a Messages stream cut short reports its `message_start`'s counts.
        r#"{"answer":{"kind":"cut"},"model":"m","api":"messages","upstream_status":200,"usage":{"input_tokens":0,"output_tokens":0}}"#,
        r#"{"answer":{"kind":"abandoned"},"model":"n","api":"messages","upstream_status":null}"#,
    ];
    let mut log = String::from(
        r#"{"seq":0,"at_ns":"0","observed_ns":"0","actions":[],"event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"}}"#,
    );
    for (seq, answer) in (1_u64..).zip(answers) {
        let mut event: Value = serde_json::from_str(answer).unwrap();
        event["kind"] = "model_answered".into();
        event["caller"] = "agent-0".into();
        event["request"] = (seq - 1).into();
        let at = (seq * 1_000_000_000).to_string();
        let answered =
            serde_json::json!({ "seq": seq, "at_ns": at, "actions": [], "event": event });
        log.push('\n');
        log.push_str(&answered.to_string());
    }
    log.push('\n');
    fs::write(record.join("log.jsonl"), log).unwrap();
    let progress = Record::open(&record)
        .unwrap()
        .progress()
        .unwrap()
        .progress
        .unwrap();
    expect![[r#"
        ModelUse {
            requests: 9,
            answers: {
                "200": 3,
                "200 cut": 2,
                "429": 1,
                "abandoned": 1,
                "barred": 1,
                "refused": 1,
            },
            failed: {
                Some(
                    "rate_limit_exceeded",
                ): 1,
            },
            not_2xx: 6,
            last_good: Some(
                7s,
            ),
            in_flight: {},
            took: [],
            first_tokens: [],
            tokens: Tokens {
                reported: 2,
                input: 2312,
                output: 5,
                cached: Some(
                    2000,
                ),
                cache_write: Some(
                    300,
                ),
                reasoning: None,
            },
            by_model: {
                (
                    Messages,
                    "m",
                ): Tokens {
                    reported: 2,
                    input: 2312,
                    output: 5,
                    cached: Some(
                        2000,
                    ),
                    cache_write: Some(
                        300,
                    ),
                    reasoning: None,
                },
            },
            unreported: {
                (
                    Messages,
                    "m",
                ): 4,
                (
                    Messages,
                    "n",
                ): 1,
            },
            dropped_headers: {},
            more_dropped_headers: false,
        }"#]]
    .assert_eq(&format!("{:#?}", progress.model));
}

// A log that names no `whole` keeps the client's `instructions`, a digest's text, as sent.
#[test]
fn rebuilds_a_request_whose_log_names_no_whole_fields() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    fs::create_dir_all(record.join("model/items")).unwrap();
    let hex = "1a00".repeat(16);
    let item = r#"{"content":"hi","role":"user","type":"message"}"#;
    fs::write(record.join("model/items").join(&hex), item).unwrap();
    let rest = format!(
        r#""instructions":"sha256:{hex}","model":"m","store":false,"tools":[{{"name":"f","type":"function"}}]}}"#
    );
    let kept = format!(r#"{{"input":["sha256:{hex}"],{rest}"#);
    fs::write(record.join("model/0.request"), &kept).unwrap();
    let raw = r#"{"tools": [], "model": "m-huge"}"#;
    fs::write(record.join("model/1.request"), raw).unwrap();
    let request = |path: &str, items: &str| {
        format!(r#"{{"path":"model/{path}.request","bytes":1,"body_bytes":1{items}}}"#)
    };
    let items = r#","items":{"field":"input","count":1}"#;
    let log = [
        r#"{"seq":0,"at_ns":"0","observed_ns":"0","actions":[],"event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"}}"#.to_owned(),
        format!(
            r#"{{"seq":1,"at_ns":"1","actions":[],"event":{{"kind":"model_answered","caller":"agent-0","request":0,"answer":{{"kind":"forwarded"}},"upstream_status":200,"kept":{{"request":{}}}}}}}"#,
            request("0", items)
        ),
        format!(
            r#"{{"seq":2,"at_ns":"2","actions":[],"event":{{"kind":"model_answered","caller":"agent-0","request":1,"answer":{{"kind":"barred","status":400,"message":"m"}},"upstream_status":null,"kept":{{"request":{}}}}}}}"#,
            request("1", "")
        ),
    ];
    fs::write(record.join("log.jsonl"), log.join("\n") + "\n").unwrap();
    let opened = Record::open(&record).unwrap();
    let rebuilt = [0, 1].map(|number| String::from_utf8(opened.model_request(number).unwrap()));
    assert_eq!(
        rebuilt.map(Result::unwrap),
        [format!("{{\"input\":[{item}],{rest}"), raw.to_owned()]
    );
}

#[test]
fn rebuilds_requests_only_from_complete_log_lines() {
    use std::io::Write as _;

    let dir = TestDir::new();
    let path = dir.path().join("20261114-120000-00000001");
    begin_record(&path);
    fs::create_dir(path.join("model")).unwrap();
    fs::write(path.join("model/0.request"), b"first").unwrap();
    fs::write(path.join("model/1.request"), b"second").unwrap();
    let record = Record::open(&path).unwrap();
    let mut log = File::create(path.join("log.jsonl")).unwrap();
    let answer = |request| {
        serde_json::json!({
            "at_ns":"0", "event":{
                "kind":"model_answered", "request":request, "answer":{"kind":"forwarded"},
                "kept":{"request":{}}, "model":"café"
            }
        })
    };
    writeln!(log, "{}", answer(0)).unwrap();
    let next = answer(1).to_string();
    let (prefix, rest) = next.as_bytes().split_at(next.find('é').unwrap() + 1);
    log.write_all(prefix).unwrap();
    assert_eq!(record.model_request(0).unwrap(), b"first");
    log.write_all(rest).unwrap();
    assert!(record.model_request(1).is_err());
    writeln!(log).unwrap();
    assert_eq!(record.model_request(1).unwrap(), b"second");
}

// Each command is busy until its lease's charge ends, so that busy is never more than charged.
#[test]
fn reads_unended_commands() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let ir = solver(serde_json::json!([lease("stopped"), lease("expired")]));
    fs::write(record.join("ir.json"), ir.to_string()).unwrap();
    let place = |class: &str| serde_json::json!({ "provider": "aws", "class": class });
    let provided = serde_json::json!({ "roles": {
        "solver": place("agent"), "stopped": place("stopped"), "expired": place("expired"),
    } });
    fs::write(record.join("provider.json"), provided.to_string()).unwrap();
    let run_started =
        serde_json::json!({ "kind": "run_started", "unix_ns": "0", "hard_end_ns": "600000000000" });
    let tick = serde_json::json!({ "kind": "tick" });
    let event = |kind: &str, lease: u64| serde_json::json!({ "kind": kind, "lease": lease });
    let deleted =
        |sandbox: &str| serde_json::json!({ "kind": "sandbox_deleted", "sandbox": sandbox });
    let start = |grant: &str, lease: u64| {
        serde_json::json!({
            "kind": "start_lease", "grant": grant, "holder": "agent-0", "lease": lease,
        })
    };
    let lease_run = |lease: u64| serde_json::json!({ "kind": "op_arrived", "request": { "kind": "lease_run", "lease": lease, "argv": [] } });
    let run =
        |lease: u64| serde_json::json!({ "kind": "run_command", "lease": lease, "command": 0 });
    let close = serde_json::json!({ "kind": "close_lease", "lease": 1 });
    let records = [
        (0, run_started, vec![]),
        (
            1,
            tick.clone(),
            vec![start("stopped", 0), start("expired", 1)],
        ),
        (2, event("lease_ready", 0), vec![]),
        (2, event("lease_ready", 1), vec![]),
        (3, lease_run(0), vec![run(0)]),
        (3, lease_run(1), vec![run(1)]),
        (5, tick, vec![close]),
        (6, deleted("lease-1"), vec![]),
        (7, event("lease_ended", 1), vec![]),
        (12, deleted("lease-0"), vec![]),
        (20, deleted("agent-0"), vec![]),
    ];
    let mut log = String::new();
    for (seq, (seconds, event, actions)) in (0_u64..).zip(records) {
        let at = (seconds * 1_000_000_000_u64).to_string();
        let record =
            serde_json::json!({ "seq": seq, "at_ns": at, "actions": actions, "event": event });
        log.push_str(&record.to_string());
        log.push('\n');
    }
    fs::write(record.join("log.jsonl"), log).unwrap();
    let progress = Record::open(&record)
        .unwrap()
        .progress()
        .unwrap()
        .progress
        .unwrap();
    let sandboxes = progress.sandboxes().into_iter();
    let used = sandboxes.map(|(place, used)| format!("{}: {:?}", place.class, used.charged));
    expect![[r#"
        agent: None
        expired: Some((3s, 2s))
        stopped: Some((10s, 9s))"#]]
    .assert_eq(&used.collect::<Vec<_>>().join("\n"));
}

// Unknown kinds read as nothing, a start without its hard end as no start; a line, event or action
// that doesn't read is left out and given, and the rest of its line counts.
#[test]
fn reads_other_builds_lines() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let started = r#"{"seq":0,"at_ns":"0","observed_ns":"0","event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"},"actions":[]}"#;
    let later = r#"{"seq":1,"at_ns":"1000000000","event":{"kind":"later","job":0},"actions":[{"kind":"later"}]}"#;
    let unnumbered =
        r#"{"seq":2,"at_ns":"2000000000","event":{"kind":"call_started"},"actions":[]}"#;
    let killed = r#"{"seq":3,"at_ns":"3000000000","event":{"kind":"command_ended","lease":0,"end":"killed"},"actions":[]}"#;
    let ungranted = r#"{"seq":4,"at_ns":"4000000000","event":{"kind":"agent_started","caller":"agent-0"},"actions":[{"kind":"start_lease","lease":0},{"kind":"finish"}]}"#;
    let leased = r#"{"seq":5,"at_ns":"5000000000","event":{"kind":"model_answered","caller":"lease-1","upstream_status":200,"answer":{"kind":"forwarded"}},"actions":[]}"#;
    let unbounded = r#"{"seq":0,"at_ns":"0","event":{"kind":"run_started","unix_ns":"0"},"actions":[{"kind":"start_agents"}]}"#;
    let untimed =
        r#"{"seq":0,"at_ns":"0","event":{"kind":"run_started","hard_end_ns":"0"},"actions":[]}"#;
    let mut read = Vec::new();
    let logs = [
        &[started, later][..],
        &[unbounded, later],
        &[started, unnumbered, "{\"seq\":", killed, later],
        &[started, ungranted, leased],
        &[untimed, later],
    ];
    for lines in logs {
        let mut log = lines.join("\n");
        log.push('\n');
        fs::write(record.join("log.jsonl"), log).unwrap();
        let readout = Record::open(&record).unwrap().progress().unwrap();
        let progress = (readout.progress).map(|progress| {
            (
                progress.last,
                progress
                    .agents
                    .get(&runtime::CallerName::Agent(0))
                    .and_then(|agent| agent.sandbox.started),
                progress.end,
            )
        });
        read.push(format!("{progress:?} {:?}", readout.unread));
    }
    expect![[r#"
        Some((1s, None, None)) []
        None []
        Some((3s, None, None)) [Unread { line: 2, part: Event, reason: "missing field `job`" }, Unread { line: 3, part: Line, reason: "EOF while parsing a value, at column 7" }, Unread { line: 4, part: Event, reason: "unknown variant `killed`, expected one of `exited`, `timed_out`, `unstarted`" }]
        Some((5s, Some(4s), Some(4s))) [Unread { line: 2, part: Action(0), reason: "missing field `holder`" }, Unread { line: 3, part: Event, reason: "lease-1 is no caller: expected `agent-<n>` or `job-<n>`" }]
        None [Unread { line: 1, part: Event, reason: "missing field `unix_ns`" }]"#]].assert_eq(&read.join("\n"));
}

#[test]
fn reads_agent_end() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let started = r#"{"seq":0,"at_ns":"0","observed_ns":"0","event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"},"actions":[]}"#;
    let collected = r#"{"seq":2,"at_ns":"31000000000","event":{"kind":"agent_collected","caller":"agent-0"},"actions":[]}"#;
    let deleted = r#"{"seq":3,"at_ns":"40000000000","event":{"kind":"sandbox_deleted","sandbox":"agent-0"},"actions":[]}"#;
    let failed = r#"{"seq":1,"at_ns":"10000000000","event":{"kind":"agent_failed","caller":"agent-0","reason":"session ended"},"actions":[]}"#;
    let torn_down = r#"{"seq":4,"at_ns":"42000000000","event":{"kind":"agent_torn_down","caller":"agent-0"},"actions":[]}"#;
    let logs = [
        ("failed before deletion", &[started, failed][..]),
        (
            "collected then deleted",
            &[started, failed, collected, deleted, torn_down],
        ),
        (
            "deleted without collection",
            &[started, failed, deleted, torn_down],
        ),
        ("never created", &[started, failed, torn_down]),
    ];
    let mut read = Vec::new();
    for (name, lines) in logs {
        let mut log = lines.join("\n");
        log.push('\n');
        fs::write(record.join("log.jsonl"), log).unwrap();
        let progress = Record::open(&record).unwrap().progress().unwrap().progress;
        let gone = progress.unwrap().agents[&runtime::CallerName::Agent(0)]
            .sandbox
            .gone;
        read.push(format!("{name}: gone {gone:?}"));
    }
    expect![[r#"
        failed before deletion: gone None
        collected then deleted: gone Some(40s)
        deleted without collection: gone Some(40s)
        never created: gone Some(42s)"#]]
    .assert_eq(&read.join("\n"));
}

/// [`workflow`] with its agent named `solver`, holding `grants`.
fn solver(grants: Value) -> Value {
    let mut ir = workflow();
    ir["roles"][0]["name"] = serde_json::json!("solver");
    ir["roles"][0]["runtime"]["agent"]["grants"] = grants;
    ir
}

/// A session `name` of the runner of that name.
fn lease(name: &str) -> Value {
    serde_json::json!({ "name": name, "session": {
        "runner": name, "instances": 1, "instance_seconds": 60, "transfer_bytes": 64,
    } })
}

// Each span runs between the core's times, its `observed_ns`, but where a record has none, as
// lease 1's delete, its `at_ns`.
#[test]
fn reads_core_times() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let train = workflow()["roles"][0]["runtime"]["agent"]["grants"][0].clone();
    let ir = solver(serde_json::json!([train, lease("runner")]));
    fs::write(record.join("ir.json"), ir.to_string()).unwrap();
    let place = |class: &str| serde_json::json!({ "provider": "aws", "class": class });
    let provided = serde_json::json!({ "roles": {
        "solver": place("agent"), "trainer": place("trainer"), "runner": place("runner"),
    } });
    fs::write(record.join("provider.json"), provided.to_string()).unwrap();
    let log = r#"{"seq":0,"at_ns":"0","observed_ns":"0","event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"},"actions":[]}
{"seq":1,"at_ns":"2000000000","observed_ns":"1000000000","event":{"kind":"op_arrived","caller":"agent-0","request":{"kind":"call","grant":"train"}},"actions":[{"kind":"start_call","caller":"agent-0","job":0,"grant":"train","payload":{"digest":"sha256:44778d82365e4af681c40d5f0eef5cf6f5899d3f0ac335050a7ed6779cf3f674","size":3},"timeout_ns":"60000000000"}]}
{"seq":2,"at_ns":"3000000000","observed_ns":"1000000000","event":{"kind":"tick"},"actions":[{"kind":"start_lease","grant":"runner","holder":"agent-0","lease":0},{"kind":"start_lease","grant":"runner","holder":"agent-0","lease":1}]}
{"seq":3,"at_ns":"5000000000","observed_ns":"2000000000","event":{"kind":"call_started","job":0},"actions":[]}
{"seq":4,"at_ns":"8000000000","observed_ns":"3000000000","event":{"kind":"lease_ready","lease":0},"actions":[]}
{"seq":5,"at_ns":"9000000000","observed_ns":"3000000000","event":{"kind":"lease_ready","lease":1},"actions":[]}
{"seq":6,"at_ns":"10000000000","observed_ns":"4000000000","event":{"kind":"op_arrived","caller":"agent-0","request":{"kind":"lease_run","lease":0,"argv":[]}},"actions":[{"kind":"run_command","lease":0,"command":0}]}
{"seq":7,"at_ns":"10000000000","observed_ns":"4000000000","event":{"kind":"op_arrived","caller":"agent-0","request":{"kind":"lease_run","lease":1,"argv":[]}},"actions":[{"kind":"run_command","lease":1,"command":0}]}
{"seq":8,"at_ns":"14000000000","observed_ns":"6000000000","event":{"kind":"command_ended","lease":0,"end":{"exited":{"code":0}}},"actions":[]}
{"seq":9,"at_ns":"15000000000","observed_ns":"9000000000","event":{"kind":"op_arrived","caller":"agent-0","request":{"kind":"lease_close","lease":0}},"actions":[{"kind":"close_lease","lease":0}]}
{"seq":10,"at_ns":"16000000000","observed_ns":"11000000000","event":{"kind":"lease_ended","lease":0},"actions":[]}
{"seq":11,"at_ns":"20000000000","observed_ns":"14000000000","event":{"kind":"tick"},"actions":[]}
{"seq":12,"at_ns":"21000000000","observed_ns":"15000000000","event":{"kind":"call_returned","job":0,"returned":[]},"actions":[]}
{"seq":13,"at_ns":"25000000000","event":{"kind":"sandbox_deleted","sandbox":"lease-1"},"actions":[]}
"#;
    fs::write(record.join("log.jsonl"), log).unwrap();
    let progress = Record::open(&record)
        .unwrap()
        .progress()
        .unwrap()
        .progress
        .unwrap();
    let sandboxes = progress.sandboxes().into_iter();
    let charged = sandboxes.map(|(place, used)| format!("{}: {:?}", place.class, used.charged));
    let calls = (progress.calls.iter()).map(|call| {
        let runtime::Sandbox {
            asked,
            started,
            gone,
            ..
        } = &call.sandbox;
        format!(
            "job {}: asked {asked:?}, started {started:?}, gone {gone:?}",
            call.job
        )
    });
    let leases = (progress.leases.iter()).map(|lease| {
        let runtime::Sandbox { started, gone, .. } = &lease.sandbox;
        format!("lease {}: ready {started:?}, gone {gone:?}", lease.lease)
    });
    let last = format!("last: {:?}", progress.last);
    let read: Vec<String> = charged.chain(calls).chain(leases).chain([last]).collect();
    expect![[r#"
        agent: None
        runner: Some((28s, 23s))
        trainer: None
        job 0: asked 1s, started Some(2s), gone Some(15s)
        lease 0: ready Some(3s), gone Some(11s)
        lease 1: ready Some(3s), gone Some(25s)
        last: 25s"#]]
    .assert_eq(&read.join("\n"));
}

// A line is taken once whole, numbered on from the lines before; a log gone, shorter or another
// file is read again from its start; a failed take leaves nothing that a later one takes twice.
#[test]
fn reads_a_growing_log() {
    let dir = TestDir::new();
    let record = dir.path().join("20261114-120000-00000001");
    begin_record(&record);
    let started = r#"{"seq":0,"at_ns":"0","observed_ns":"0","event":{"kind":"run_started","unix_ns":"0","hard_end_ns":"600000000000"},"actions":[]}"#;
    let unnumbered =
        r#"{"seq":1,"at_ns":"1000000000","event":{"kind":"call_started"},"actions":[]}"#;
    let finished =
        r#"{"seq":2,"at_ns":"2000000000","event":{"kind":"tick"},"actions":[{"kind":"finish"}]}"#;
    let log = record.join("log.jsonl");
    let opened = Record::open(&record).unwrap();
    let mut fold = opened.fold();
    let mut read = Vec::new();
    let mut take = || {
        let started_over = match fold.take() {
            Ok(started_over) => started_over.map(|started_over| started_over.to_string()),
            Err(error) => {
                read.push(
                    error
                        .to_string()
                        .replace(&dir.path().display().to_string(), "…"),
                );
                return;
            }
        };
        let readout = fold.readout().unwrap();
        let whole = format!("{:?}", opened.progress().unwrap());
        assert_eq!(format!("{readout:?}"), whole, "the log read in pieces");
        let progress = (readout.progress).map(|progress| (progress.last, progress.end));
        read.push(format!(
            "{started_over:?} {progress:?} {:?}",
            readout.unread
        ));
    };
    let (head, tail) = finished.split_at(40);
    fs::write(&log, "").unwrap();
    take();
    fs::write(&log, format!("{started}\n{unnumbered}\n{head}")).unwrap();
    take();
    let grown = format!("{started}\n{unnumbered}\n{finished}\n{unnumbered}\n");
    fs::write(&log, &grown).unwrap();
    take();
    fs::write(&log, format!("{unnumbered}\n{started}\n{tail}")).unwrap();
    take();
    let other = record.join("other.jsonl");
    fs::write(&other, &grown).unwrap();
    fs::rename(&other, &log).unwrap();
    take();
    fs::remove_file(&log).unwrap();
    take();
    fs::create_dir(&log).unwrap();
    take();
    fs::remove_dir(&log).unwrap();
    fs::write(&log, &grown).unwrap();
    take();
    expect![[r#"
        None None []
        None Some((1s, None)) [Unread { line: 2, part: Event, reason: "missing field `job`" }]
        None Some((2s, Some(2s))) [Unread { line: 2, part: Event, reason: "missing field `job`" }, Unread { line: 4, part: Event, reason: "missing field `job`" }]
        Some("its log is 247 bytes, shorter than the 364 bytes read of it before: reading it again from its start") Some((1s, None)) [Unread { line: 1, part: Event, reason: "missing field `job`" }]
        Some("its log is another file than the one 203 bytes were read of before: reading it from its start") Some((2s, Some(2s))) [Unread { line: 2, part: Event, reason: "missing field `job`" }, Unread { line: 4, part: Event, reason: "missing field `job`" }]
        Some("its log is gone, after 364 bytes were read of it: reading the next log there from its start") None []
        …/20261114-120000-00000001/log.jsonl: Is a directory (os error 21)
        None Some((2s, Some(2s))) [Unread { line: 2, part: Event, reason: "missing field `job`" }, Unread { line: 4, part: Event, reason: "missing field `job`" }]"#]]
    .assert_eq(&read.join("\n"));
}
