//! What a containerd provider shares among its sandboxes, with no containerd: its settings, as
//! a configuration gives them, and the cores and GPUs that runs reserve in a ledger of a
//! temporary directory, as concurrent runs on one machine do.

use std::num::NonZeroU32;

use containerd_provider::{Device, Settings, Shares, fits, reserve, share};
use expect_test::{Expect, expect};
use provider::{Role, RunTag};
use schema::ir::{AbsolutePath, Name};
use schema::workflow::Workflow;
use serde_json::{Value, json};
use test_support::TestDir;
use test_support::suite::suite_role;
use test_support::workflows::{asset_file, holding, leasing};

/// The settings that `table` gives, as a configuration's table of them would, or why not.
fn settings(table: Value) -> Result<Settings, String> {
    serde_json::from_value(table).map_err(|error| error.to_string())
}

fn gpus(devices: &[&str]) -> Value {
    json!({ "model": "NVIDIA H200 NVL", "devices": devices })
}

/// A role of `instances` sandboxes, each with `gpus` GPUs and one core.
fn role(name: &str, instances: u32, gpus: u32) -> Role {
    Role {
        instances: NonZeroU32::new(instances).unwrap(),
        gpus,
        ..suite_role(name)
    }
}

fn run(name: &str) -> RunTag {
    RunTag::try_from(format!("pk-{}-{name}", std::process::id())).unwrap()
}

fn workflow(raw: Value) -> Workflow {
    Workflow::parse(&serde_json::from_value(raw).unwrap()).unwrap()
}

fn shown<T>(result: Result<T, String>, show: impl Fn(T) -> String) -> String {
    result.map_or_else(|error| format!("refused: {error}"), show)
}

fn check(lines: &[String], expect: &Expect) {
    expect.assert_eq(&lines.join("\n"));
}

#[test]
fn classes() {
    let classes = |table| {
        shown(settings(table), |settings| {
            let classes = settings.classes().into_iter().map(|(name, gpu)| match gpu {
                None => name.to_string(),
                Some(gpu) => format!("{name} ({} × {})", gpu.count, gpu.model),
            });
            classes.collect::<Vec<_>>().join(", ")
        })
    };
    check(
        &[
            classes(json!({})),
            classes(
                json!({ "gpus": gpus(&["0", "GPU-8b6f2a1e-0000-0000-0000-000000000000", "2"]) }),
            ),
        ],
        &expect![[r#"
            container
            container, container-gpu-1 (1 × NVIDIA H200 NVL), container-gpu-2 (2 × NVIDIA H200 NVL), container-gpu-3 (3 × NVIDIA H200 NVL)"#]],
    );
}

#[test]
fn refused_settings() {
    let mount = |destination: &str| json!({ "source": "/srv/team", "destination": destination });
    let cases = [
        json!({ "gpus": gpus(&[]) }),
        json!({ "gpus": gpus(&["0", "1", "0"]) }),
        json!({ "gpus": gpus(&["0,1"]) }),
        json!({ "gpus": { "model": "NVIDIA H200 NVL", "devices": ["0"], "hook": "hook" } }),
        json!({ "roles": { "agent": { "mounts": [mount("/")] } } }),
        json!({ "roles": { "agent": { "mounts": [mount("/pumpkin/home/team")] } } }),
        json!({ "roles": { "agent": { "mounts": [mount("/.pumpkin")] } } }),
        json!({ "roles": { "agent": { "mounts": [mount("/dev/shm")] } } }),
        json!({ "roles": { "agent": { "mounts": [mount("/team"), mount("/team")] } } }),
        json!({ "roles": { "agent": { "mounts": [{ "source": "team", "destination": "/team" }] } } }),
        json!({ "roles": { "agent": { "network": "/run/netns/a" }, "trainer": { "network": "/run/netns/a" } } }),
        json!({ "roles": { "agent": { "shm_bytes": 0 } } }),
    ];
    let lines = cases
        .into_iter()
        .map(|table| shown(settings(table), |_| "taken".to_owned()));
    check(
        &lines.collect::<Vec<_>>(),
        &expect![[r#"
            refused: `gpus` lists no `devices`: list the GPUs that the provider may hand out, such as `["0", "1"]`, or remove `gpus`
            refused: `gpus` lists the device `0` twice: list each once
            refused: `0,1` is no GPU device: name one by its index or UUID, as `nvidia-smi --list-gpus` lists it, such as `0`
            refused: `hook` is not a normalized absolute path: start with `/`, and use no empty, `.` or `..` components and no NUL byte
            refused: a mount's `destination` is `/`: name a directory below it
            refused: a mount's `destination`, `/pumpkin/home/team`, is at or below `/pumpkin`, which every sandbox holds for Pumpkin or the kernel: name a path outside `/pumpkin`, `/.pumpkin`, `/proc`, `/sys` and `/dev`
            refused: a mount's `destination`, `/.pumpkin`, is at or below `/.pumpkin`, which every sandbox holds for Pumpkin or the kernel: name a path outside `/pumpkin`, `/.pumpkin`, `/proc`, `/sys` and `/dev`
            refused: a mount's `destination`, `/dev/shm`, is at or below `/dev`, which every sandbox holds for Pumpkin or the kernel: name a path outside `/pumpkin`, `/.pumpkin`, `/proc`, `/sys` and `/dev`
            refused: two mounts have the `destination` `/team`: give each its own
            refused: `team` is not a normalized absolute path: start with `/`, and use no empty, `.` or `..` components and no NUL byte
            refused: roles `agent` and `trainer` both join the network namespace `/run/netns/a`, where their sandboxes would share one loopback and `sandboxd`'s model port on it: give each role a namespace of its own
            refused: invalid value: integer `0`, expected a nonzero u64"#]],
    );
}

#[test]
fn role_settings() {
    let table = json!({ "roles": { "trainer": {
        "network": "/run/netns/trainer",
        "shm_bytes": 17_179_869_184_u64,
        "mounts": [
            { "source": "/srv/model", "destination": "/model" },
            { "source": "/srv/team", "destination": "/team", "read_only": false },
        ],
    } } });
    let settings = settings(table).unwrap();
    let trainer = settings.role(&Name::from_static("trainer")).unwrap();
    let mounts: Vec<String> = (trainer.mounts().iter())
        .map(|mount| {
            let access = if mount.read_only { "ro" } else { "rw" };
            format!("{} at {}, {access}", mount.source, mount.destination)
        })
        .collect();
    check(
        &[
            format!("network: {:?}", trainer.network().map(AbsolutePath::as_str)),
            format!("shm_bytes: {:?}", trainer.shm_bytes()),
            format!("mounts: {}", mounts.join("; ")),
            format!(
                "agent: {:?}",
                settings.role(&Name::from_static("agent")).is_some()
            ),
            format!("gpus: {:?}", settings.gpus().is_some()),
        ],
        &expect![[r#"
            network: Some("/run/netns/trainer")
            shm_bytes: Some(17179869184)
            mounts: /srv/model at /model, ro; /srv/team at /team, rw
            agent: false
            gpus: false"#]],
    );
}

#[test]
fn settings_against_the_workflow() {
    let provider = Name::from_static("local");
    let checked = |table: Value, raw: Value| {
        let settings = settings(table).unwrap();
        shown(settings.check(&provider, &workflow(raw)), |()| {
            "fits".to_owned()
        })
    };
    let mount = |destination: &str| json!({ "source": "/srv/team", "destination": destination });
    let with_gpus = |count: u32| {
        let mut raw = test_support::workflow();
        for role in [0, 1] {
            raw["roles"][role]["needs"]["gpu"] =
                json!({ "count": count, "model": "NVIDIA H200 NVL" });
        }
        raw
    };
    let holds = || holding("/opt/model", json!([asset_file("weights", 'a')]));
    let lines = vec![
        checked(json!({}), test_support::workflow()),
        checked(
            json!({ "roles": { "trainer": { "mounts": [mount("/team")], "network": "/run/netns/t" } } }),
            test_support::workflow(),
        ),
        checked(json!({ "roles": { "eng9": {} } }), test_support::workflow()),
        checked(
            json!({ "roles": { "trainer": { "mounts": [mount("/opt")] } } }),
            holds(),
        ),
        checked(
            json!({ "roles": { "trainer": { "mounts": [mount("/opt/model/x")] } } }),
            holds(),
        ),
        checked(
            json!({ "roles": { "trainer": { "mounts": [mount("/opt/other")] } } }),
            holds(),
        ),
        checked(
            json!({ "roles": { "gpu": { "network": "/run/netns/gpu" } } }),
            leasing(),
        ),
        checked(json!({ "gpus": gpus(&["0", "1"]) }), with_gpus(1)),
        checked(json!({ "gpus": gpus(&["0", "1", "2"]) }), with_gpus(2)),
    ];
    check(
        &lines,
        &expect![[r#"
            fits
            fits
            refused: `[providers.local.containerd.roles.eng9]` names role `eng9`, which the workflow lacks: name one of `agent`, `trainer`, `final_judge`, or remove the table
            refused: `[providers.local.containerd.roles.trainer]` mounts `/opt`, which would meet the role's asset at `/opt/model`: name a destination apart from it
            refused: `[providers.local.containerd.roles.trainer]` mounts `/opt/model/x`, which would meet the role's asset at `/opt/model`: name a destination apart from it
            fits
            refused: `[providers.local.containerd.roles.gpu]` names a `network`, but the run may run 2 of the role's sandboxes at once, which would share the namespace's loopback and `sandboxd`'s model port on it: remove `network`, or run one at a time
            fits
            refused: the workflow's roles need 4 GPUs at once, and provider `local` may hand out 3: list more in `[providers.local.containerd.gpus]`, or give the roles fewer"#]],
    );
}

#[test]
fn missing_host_paths() {
    let scratch = TestDir::new();
    let dir = scratch.path().to_str().unwrap();
    let provider = Name::from_static("local");
    let checked = |table: Value| {
        let settings = settings(table).unwrap();
        let checked = settings
            .check_host(&provider)
            .map_err(|e| e.replace(dir, "<dir>"));
        shown(checked, |()| "present".to_owned())
    };
    let lines = vec![
        checked(json!({ "roles": { "agent": {
            "mounts": [{ "source": dir, "destination": "/team" }], "network": dir,
        } } })),
        checked(json!({ "roles": { "agent": {
            "mounts": [{ "source": format!("{dir}/absent"), "destination": "/team" }],
        } } })),
        checked(json!({ "roles": { "agent": { "network": format!("{dir}/netns") } } })),
        checked(
            json!({ "gpus": { "model": "NVIDIA H200 NVL", "devices": ["0"], "hook": format!("{dir}/hook") } }),
        ),
        checked(json!({ "gpus": { "model": "NVIDIA H200 NVL", "devices": ["0"], "hook": dir } })),
    ];
    check(
        &lines,
        &expect![[r#"
            present
            refused: `[providers.local.containerd.roles.agent]` names the mount source `<dir>/absent`, which can't be found on this machine (No such file or directory (os error 2)): make it, or name one that exists
            refused: `[providers.local.containerd.roles.agent]` names the network namespace `<dir>/netns`, which can't be found on this machine (No such file or directory (os error 2)): make it, or name one that exists
            refused: `[providers.local.containerd.gpus]` names the hook `<dir>/hook`, which can't be found on this machine (No such file or directory (os error 2)): install the NVIDIA Container Toolkit, or name where its `nvidia-container-runtime-hook` is in `hook`
            present"#]],
    );
}

/// The shares of a machine whose provider may hand out `devices`, in a ledger of `scratch`'s.
fn machine(scratch: &TestDir, devices: &[&str]) -> Shares {
    let devices = devices
        .iter()
        .map(|d| serde_json::from_value(json!(d)).unwrap());
    Shares::of_machine(scratch.path(), "engine", devices.collect()).unwrap()
}

fn gpus_of(shares: &Shares, run: &RunTag, role: &Role, instance: u32) -> String {
    shown(share(shares, run, role, instance), |share| {
        let gpus: Vec<&str> = share.gpus.iter().map(Device::as_str).collect();
        // Each holds a core, of as many CPUs as the machine's cores have.
        assert!(!share.cpus.cpus().is_empty(), "a share holds no CPU");
        format!("GPUs {gpus:?}")
    })
}

#[test]
fn gpu_shares() {
    let scratch = TestDir::new();
    let shares = machine(&scratch, &["0", "1", "2", "3"]);
    let agent = || role("agent", 1, 0);
    let trainer = || role("trainer", 1, 2);
    let runner = || role("runner", 2, 1);
    let last = || role("final", 1, 3);
    let phases = [vec![agent(), trainer(), runner()], vec![last()]];
    let first = run("first");
    let held = reserve(&shares, &first, &phases).unwrap();
    let mut lines = vec![
        format!("fits: {:?}", fits(&shares, &phases).map(|(_, gpus)| gpus)),
        format!("agent: {}", gpus_of(&shares, &first, &agent(), 0)),
        format!("trainer: {}", gpus_of(&shares, &first, &trainer(), 0)),
        format!("runner 0: {}", gpus_of(&shares, &first, &runner(), 0)),
        format!("runner 1: {}", gpus_of(&shares, &first, &runner(), 1)),
        format!("final: {}", gpus_of(&shares, &first, &last(), 0)),
        format!(
            "a role of another need: {}",
            gpus_of(&shares, &first, &role("trainer", 1, 1), 0)
        )
        .replace(first.as_str(), "<first>"),
    ];
    let second = run("second");
    let one = [vec![role("solo", 1, 1)]];
    let refused = reserve(&shares, &second, &one).map(drop);
    lines.push(
        format!("another run while it holds them: {refused:?}").replace(first.as_str(), "<first>"),
    );
    drop(held);
    let taken = reserve(&shares, &second, &one).unwrap();
    lines.push(format!(
        "once it ends: {}",
        gpus_of(&shares, &second, &role("solo", 1, 1), 0)
    ));
    let third = run("third");
    let rest = [vec![role("rest", 1, 3)]];
    let beside = reserve(&shares, &third, &rest).map(drop);
    lines.push(format!("the rest beside it: {beside:?}"));
    lines.push(format!(
        "which are: {}",
        gpus_of(&shares, &third, &role("rest", 1, 3), 0)
    ));
    drop(taken);
    check(
        &lines,
        &expect![[r#"
            fits: Ok(4)
            agent: GPUs []
            trainer: GPUs ["0", "1"]
            runner 0: GPUs ["2"]
            runner 1: GPUs ["3"]
            final: GPUs ["0", "1", "2"]
            a role of another need: refused: run <first> holds 2 GPUs for instance 0 of role `trainer`, which needs 1: reserve them for the role's needs
            another run while it holds them: Err("the run's roles need 1 GPUs at once (`solo` 1), and run <first> hold 4 of the 4 that the provider may hand out: run it once it ends, or give its roles fewer GPUs")
            once it ends: GPUs ["0"]
            the rest beside it: Ok(())
            which are: GPUs ["1", "2", "3"]"#]],
    );
}

#[test]
fn gpus_beyond_the_machine() {
    let scratch = TestDir::new();
    let four = machine(&scratch, &["0", "1", "2", "3"]);
    let none = machine(&scratch, &[]);
    let phases = [vec![role("trainer", 2, 2), role("judge", 1, 1)]];
    let lines = vec![
        format!("{:?}", fits(&four, &phases).map(drop)),
        format!("{:?}", reserve(&four, &run("beyond"), &phases).map(drop)),
        format!("{:?}", fits(&none, &[vec![role("judge", 1, 1)]]).map(drop)),
        format!("{:?}", fits(&none, &[vec![role("agent", 1, 0)]]).map(drop)),
    ];
    check(
        &lines,
        &expect![[r#"
            Err("the roles that run at once need more GPUs than the 4 that the provider may hand out (`trainer` 2 for each of 2, `judge` 1): change their needs, or list more of the machine's GPUs in the provider's `gpus`")
            Err("the roles that run at once need more GPUs than the 4 that the provider may hand out (`trainer` 2 for each of 2, `judge` 1): change their needs, or list more of the machine's GPUs in the provider's `gpus`")
            Err("the roles that run at once need more GPUs than the 0 that the provider may hand out (`judge` 1): change their needs, or list more of the machine's GPUs in the provider's `gpus`")
            Ok(())"#]],
    );
}
