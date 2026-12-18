//! `sandboxd` and the gateway's end of its session, together, meeting at a socket of the
//! sandbox's own, at a TCP address on the loopback, or where `sandboxd` listens on the loopback,
//! behind the stand-in TLS edge. A companion's listens under TLS of its own, behind a stand-in
//! relay too. `sandboxd` runs here as an ordinary process, not as a
//! sandbox's first process, and a temporary directory stands in for the sandbox. So `sandboxd`
//! serves no ops, which it serves only at the sandbox's own `/pumpkin`, nor the model endpoint,
//! at a port of the sandbox's own loopback. A fake gateway sends what the gateway's end never
//! would, or holds up what only a slow link would, having read the hello.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test helper fails the test that calls it"
)]
#![expect(clippy::disallowed_methods, reason = "nextest bounds each test")]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use carrier::attested::{GatewayAddress, Listener};
use carrier::socket::Sockets;
use carrier::tunnel::{Dialer, Unreached};
use expect_test::{Expect, expect};
use gateway::{Arrival, Process, Put};
use schema::frame;
use schema::frame::MAX_BODY_BYTES;
use schema::ir::{AbsolutePath, Argv, CompanionName, Env, EnvVar, Mode, Name};
use schema::sandbox::tree::Limits;
use schema::sandbox::{
    Admission, Endpoint, Entry, ExitStatus, FromSandbox, HelloReply, LISTEN_PORT, Launch,
    Listening, PROTOCOL_VERSION, Presented, PrivateDial, RelativePath, Relayed, Root,
    SANDBOXD_ATTESTATION, SANDBOXD_GIVEN, SANDBOXD_GRANT, SANDBOXD_TLS_CERTIFICATE,
    SANDBOXD_TLS_KEY, SOCKET_NAME, SocketDial, ToSandbox, dir_mode, file_mode, read_admission,
    write_presentation,
};
use serde_json::{Value, json};
use stdx::Deadline;
use stdx::process::Environment;
use stdx::time::Machine;
use test_support::{HUNG, TestDir, hung};

type Session = gateway::Session<Machine>;

const PATH_ONLY: Environment = Environment::Only(&["PATH"]);

// The programs that `sandboxd` and the tests' commands run, on a `PATH` of their own. Its
// `nvidia-smi` names no GPU, so the hello names none and no start waits on a probe for them.
const TOOLS: [&str; 8] = ["sh", "env", "sleep", "stat", "chmod", "mkdir", "wc", "cp"];

// An `nvidia-smi` that records the environment it is run with, beside itself, and fails.
const PROBE: &str = "#!/bin/sh\nenv > \"$0.env\"\nexit 1\n";

// A registration grant that no gateway of the tests issues.
const GRANT: &str = "00112233445566778899aabbccddeeff";

// The companion whose `sandboxd` listens under TLS.
const COMPANION: &str = "companion";

// The attestation of the sandbox that dials over TCP, which its registration's check admits.
const ATTESTATION: &str = "the sandbox's attestation";

#[derive(Clone, Copy)]
enum Meeting {
    // `sandboxd` gets each of `SANDBOXD_GIVEN` in its environment all the same, which a command
    // and the probe for GPUs show they don't get.
    Socket,
    Tcp,
    Listen,
    // As the companion `COMPANION`, under TLS, behind a stand-in for its sandbox's relay.
    Relayed,
}

#[expect(
    dead_code,
    reason = "the issuers are held for their drop, which ends the meeting"
)]
enum Gateway {
    Sockets(Sockets),
    Tcp(Listener, SocketAddr),
    Listen(SocketAddrV4),
}

struct Sandbox {
    root: PathBuf,
    path: OsString,
    gateway: Gateway,
    session: Session,
    arrivals: Receiver<Arrival>,
    sandboxd: Child,
    commands: Cell<u32>,
    dir: TestDir,
}

impl Sandbox {
    fn start(meeting: Meeting) -> Self {
        let sandboxd = stdx::process::command(env!("CARGO_BIN_EXE_sandboxd"), PATH_ONLY);
        Self::start_with(meeting, sandboxd)
    }

    #[expect(clippy::too_many_lines, reason = "it sets up each meeting")]
    fn start_with(meeting: Meeting, mut sandboxd: Command) -> Self {
        let dir = TestDir::new();
        // Without symbolic links, as the kernel names the working directories that `processes`
        // finds the sandbox's processes by.
        let root = fs::canonicalize(dir.path()).unwrap();
        let path = tools(&root);
        sandboxd.env("PATH", &path);
        let mut in_the_clear = Vec::new();
        let (gateway, meeting_of) = match meeting {
            Meeting::Socket => {
                let sockets = Sockets::create(root.join("sockets")).unwrap();
                let name = Name::try_from("sandbox".to_owned()).unwrap();
                let (SocketDial { dir }, meeting) = sockets.issue(&name).unwrap();
                sandboxd
                    .arg(dir.join(SOCKET_NAME))
                    .envs(SANDBOXD_GIVEN.map(|name| (name, GRANT)));
                (Gateway::Sockets(sockets), meeting)
            }
            Meeting::Tcp => {
                let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                let address = GatewayAddress::try_from(loopback).unwrap();
                let listener = Listener::bind(&address).unwrap();
                let (PrivateDial { gateway }, unattested) = listener.issue(Deadline::after(HUNG));
                let meeting = unattested.admitting(|attestation, peer| {
                    let ours = attestation.bytes() == ATTESTATION.as_bytes() && peer.is_loopback();
                    ours.then_some(())
                        .ok_or_else(|| "it isn't the sandbox's".to_owned())
                });
                sandboxd
                    .arg(gateway.to_string())
                    .env(SANDBOXD_ATTESTATION, ATTESTATION);
                (Gateway::Tcp(listener, gateway), meeting)
            }
            Meeting::Listen => {
                let dialer = Dialer::new(test_support::edge::client());
                let (Listening { grant }, unreached) = dialer.issue().unwrap();
                let address = unlistened();
                sandboxd
                    .args([
                        "--listen",
                        &address.to_string(),
                        "--by",
                        &unix_seconds(3600),
                    ])
                    .env(SANDBOXD_GRANT, grant.digits());
                let port = test_support::edge::front(address.into());
                let endpoint = Endpoint::new(test_support::edge::NAME.to_owned(), port).unwrap();
                (Gateway::Listen(address), unreached.at(endpoint))
            }
            Meeting::Relayed => {
                let dialer = Dialer::new(test_support::edge::client());
                let (relayed, unreached) = dialer.relayed(&companion()).unwrap();
                write_presentation(&mut in_the_clear, Presented::Grant(&relayed.grant)).unwrap();
                let address = unlistened();
                let by = unix_seconds(3600);
                sandboxd
                    .args(["--listen", &address.to_string(), "--by", &by, "--tls"])
                    .envs(given(&relayed));
                let companions = BTreeMap::from([(companion(), address.into())]);
                let relay = test_support::relayed::relay(companions);
                let port = test_support::edge::front(relay.address);
                let endpoint = Endpoint::new(test_support::edge::NAME.to_owned(), port).unwrap();
                (Gateway::Listen(address), unreached.at(endpoint))
            }
        };
        let sandboxd = sandboxd.spawn().unwrap();
        // Dialed only once `sandboxd` listens, as a dial before would wait a redial out.
        if let Gateway::Listen(address) = gateway {
            listened(address);
            if matches!(meeting, Meeting::Relayed) {
                // A peer that speaks no TLS comes first, and presents the grant in the clear. The
                // gateway's meeting comes after it, so the listen went on.
                let hello = heard_hello(address.into(), &in_the_clear);
                assert!(!hello, "a peer that speaks no TLS was to hear no hello");
            }
        }
        let (mut session, arrivals) =
            test_support::open(meeting_of, hung(), test_support::SessionOptions::default())
                .unwrap();
        let dirs = ["in", "out", "home", "log"].map(relative);
        session
            .put(
                &absolute(&root),
                dirs.map(|dir| Put::Dir(dir, dir_mode())),
                hung(),
            )
            .unwrap();
        Self {
            root,
            path,
            gateway,
            session,
            arrivals,
            sandboxd,
            commands: Cell::new(0),
            dir,
        }
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn exit(&self, process: Process, wait: Duration) -> Option<ExitStatus> {
        match self.arrivals.recv_timeout(wait) {
            Ok(Arrival::Exited {
                process: exited,
                status,
            }) if exited == process => Some(status),
            Err(RecvTimeoutError::Timeout) => None,
            arrived => panic!("the exit of {process:?} was to arrive, not {arrived:?}"),
        }
    }

    fn at(&self, relative: &str) -> AbsolutePath {
        absolute(&self.root.join(relative))
    }

    fn sh(&self, script: &str, env: &[&str]) -> Launch {
        let n = self.commands.get() + 1;
        self.commands.set(n);
        let env = env
            .iter()
            .map(|var| EnvVar::try_from((*var).to_owned()).unwrap());
        Launch {
            argv: Argv::try_from(["sh", "-c", script].map(str::to_owned).to_vec()).unwrap(),
            env: Env::try_from(env.collect::<Vec<_>>()).unwrap(),
            cwd: self.at("home"),
            stdin: None,
            stdout: self.at(&format!("log/{n}.stdout")),
            stderr: self.at(&format!("log/{n}.stderr")),
        }
    }

    fn collect(&mut self, dir: &str) -> Result<Vec<String>, String> {
        let collected = self.root.join("collected");
        fs::create_dir_all(&collected).unwrap();
        let limits = Limits {
            bytes: 4 << 20,
            entries: 100,
        };
        let into = collected.join(dir.replace('/', "-"));
        let outcome = self.session.collect(&self.at(dir), &into, limits, hung());
        outcome.map_err(|error| self.show(&error))?;
        let mut lines = Vec::new();
        self.list(&collected, &into, &mut lines);
        Ok(lines)
    }

    fn list(&self, base: &Path, dir: &Path, lines: &mut Vec<String>) {
        let mut paths: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        if paths.is_empty() {
            lines.push(format!("{}/", dir.strip_prefix(base).unwrap().display()));
        }
        for path in paths {
            if path.is_dir() {
                self.list(base, &path, lines);
            } else {
                let name = path.strip_prefix(base).unwrap().display();
                let contents = match String::from_utf8(fs::read(&path).unwrap()) {
                    Ok(text) => self.show(&text.trim_end()),
                    Err(bytes) => format!("{} bytes", bytes.as_bytes().len()),
                };
                lines.push(format!("{name}: {contents}"));
            }
        }
    }

    fn show(&self, text: &dyn std::fmt::Display) -> String {
        text.to_string()
            .replace(self.root.to_str().unwrap(), "$ROOT")
    }

    fn sandboxd(&self, args: &[&OsStr], env: &[(&str, &OsStr)]) -> Child {
        sandboxd(&self.path, args, env)
    }
}

fn companion() -> CompanionName {
    CompanionName::try_from(COMPANION.to_owned()).unwrap()
}

/// What `relayed` gives its companion's `sandboxd`, each in the variable that holds it.
fn given(relayed: &Relayed) -> [(&'static str, String); 3] {
    let Relayed { grant, identity } = relayed;
    [
        (SANDBOXD_GRANT, grant.digits()),
        (SANDBOXD_TLS_CERTIFICATE, identity.certificate_digits()),
        (SANDBOXD_TLS_KEY, identity.key_digits()),
    ]
}

fn absolute(path: &Path) -> AbsolutePath {
    AbsolutePath::try_from(path.to_str().unwrap().to_owned()).unwrap()
}

fn relative(path: &str) -> RelativePath {
    RelativePath::try_from(path.to_owned()).unwrap()
}

/// A `PATH` of one directory below `dir`, which holds links to [`TOOLS`], and [`PROBE`].
fn tools(dir: &Path) -> OsString {
    let path = env::var_os("PATH").unwrap();
    let bin = dir.join("bin");
    fs::create_dir(&bin).unwrap();
    for name in TOOLS {
        let Some(tool) = (env::split_paths(&path).map(|dir| dir.join(name))).find(|t| t.is_file())
        else {
            panic!("`{name}` isn't on PATH: install it");
        };
        symlink(tool, bin.join(name)).unwrap();
    }
    let probe = bin.join("nvidia-smi");
    fs::write(&probe, PROBE).unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();
    bin.into_os_string()
}

fn unlistened() -> SocketAddrV4 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
    // A child that another test spawns holds a copy of each descriptor until it executes its
    // program, which keeps a dropped listener listening, so a dial there would meet it, then a
    // reset, and a listen there would fail. Shut down for reads, a listener stops listening and
    // frees its port, in every copy, at once.
    // Another process may take the freed port before `sandboxd` binds it, a race left as known.
    let socket = TcpStream::from(OwnedFd::from(listener));
    socket.shutdown(Shutdown::Read).unwrap();
    address
}

/// Returns once a socket listens at `address`, as `/proc/net/tcp` lists it.
// Its local address is the IP address's bytes as a native integer, then the port, in hexadecimal,
// and `0A` is the state LISTEN (`proc_net_tcp(5)`).
fn listened(address: SocketAddrV4) {
    let ip = u32::from_ne_bytes(address.ip().octets());
    let local = format!("{ip:08X}:{:04X}", address.port());
    let by = Deadline::after(HUNG);
    loop {
        let table = fs::read_to_string("/proc/net/tcp").unwrap();
        let listed = table.lines().skip(1).any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[1] == local && fields[3] == "0A"
        });
        if listed {
            return;
        }
        assert!(
            by.remaining().is_some(),
            "sandboxd never listened: it should listen as it starts"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn processes(root: &Path, timeout: Duration, done: impl Fn(&[u32]) -> bool) -> Vec<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        // A process may exit between being listed and being looked at, and a zombie has no working
        // directory.
        let found: Vec<u32> = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let pid = entry.file_name().to_str()?.parse().ok()?;
                let cwd = fs::read_link(entry.path().join("cwd")).ok()?;
                cwd.starts_with(root).then_some(pid)
            })
            .collect();
        if done(&found) || Instant::now() >= deadline {
            return found;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn exited(sandboxd: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = sandboxd.try_wait().unwrap() {
            return status;
        }
        thread::sleep(Duration::from_millis(10));
    }
    sandboxd.kill().unwrap();
    sandboxd.wait().unwrap();
    panic!("sandboxd ran on 10 s after its session ended: it should exit with the session");
}

fn check(meeting: Meeting, scenario: impl FnOnce(&mut Sandbox) -> Vec<String>, expect: &Expect) {
    let mut sandbox = Sandbox::start(meeting);
    let mut lines = scenario(&mut sandbox);
    lines.extend(sandbox.end());
    // The protocol's version, which a change to the protocol moves, as a hello shows it.
    let text = (lines.join("\n"))
        .replace(
            &format!("\"version\":{PROTOCOL_VERSION}"),
            "\"version\":<version>",
        )
        .replace(
            &format!("\"version\": Number({PROTOCOL_VERSION})"),
            "\"version\": Number(<version>)",
        );
    expect.assert_eq(&text);
}

impl Sandbox {
    fn end(self) -> Vec<String> {
        let mut lines = Vec::new();
        let Self {
            root,
            gateway,
            session,
            arrivals,
            path: _,
            mut sandboxd,
            commands: _,
            dir,
        } = self;
        drop(session);
        // The meeting ends with the session it opened.
        drop(gateway);
        lines.extend(
            arrivals
                .try_iter()
                .map(|arrival| format!("then {arrival:?}")),
        );
        lines.push(format!("sandboxd: {}", exited(&mut sandboxd)));
        let left = processes(&root, HUNG, <[u32]>::is_empty);
        lines.push(format!("left running: {}", left.len()));
        if !left.is_empty() {
            // `kill` fails for any that exited meanwhile, which is as good as killed.
            let pids = left.iter().map(u32::to_string);
            stdx::process::command("kill", PATH_ONLY)
                .args(["--signal", "KILL"])
                .args(pids)
                .status()
                .unwrap();
        }
        drop(dir);
        lines
    }
}

#[test]
fn puts_runs_and_collects() {
    check(
        Meeting::Socket,
        put_run_collect,
        &expect![[r#"
            exited: Code(3)
            out/empty/
            out/evidence/payload: 2109497 bytes
            out/result.json: {"bytes": 2109497}
            payload collected intact: true
            log/1.stderr: warning
            log/1.stdout: home=/pumpkin/home mode=train path=/usr/bin:/bin in $ROOT/home
            the command was given: []
            the probe for GPUs was given: []
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

fn put_run_collect(sandbox: &mut Sandbox) -> Vec<String> {
    let (dir, payload) = (relative("in/payload"), relative("in/payload/raw"));
    // Over two frames, and kept as evidence, so that it is put and collected in several.
    let raw = pattern(2 * MAX_BODY_BYTES + 12345);
    let root = absolute(&sandbox.root);
    let put = [
        Put::Dir(dir, dir_mode()),
        Put::File(payload, file_mode(), &raw),
    ];
    sandbox.session.put(&root, put, hung()).unwrap();
    let script = r#"
        printf '{"bytes": %s}' "$(wc --bytes < ../in/payload/raw)" > ../out/result.json
        mkdir ../out/evidence && cp ../in/payload/raw ../out/evidence/payload
        mkdir ../out/empty
        echo "home=$HOME mode=$MODE path=$PATH in $(pwd)"
        env > ../command.env
        echo warning >&2
        exit 3"#;
    let launch = sandbox.sh(
        script,
        &["HOME=/pumpkin/home", "MODE=train", "PATH=/usr/bin:/bin"],
    );
    let command = sandbox.session.start(launch, hung()).unwrap();
    let exited = sandbox.exit(command, Duration::from_secs(10)).unwrap();
    let mut lines = vec![format!("exited: {exited:?}")];
    sandbox.session.freeze(hung()).unwrap();
    lines.extend(sandbox.collect("out").unwrap());
    let kept = fs::read(sandbox.root.join("collected/out/evidence/payload")).unwrap();
    lines.push(format!("payload collected intact: {}", kept == raw));
    lines.extend(sandbox.collect("log").unwrap());
    let ran = [
        ("the command", "command.env"),
        ("the probe for GPUs", "bin/nvidia-smi.env"),
    ];
    for (program, env) in ran {
        let env = fs::read_to_string(sandbox.root.join(env)).unwrap();
        let given: Vec<&str> = (env.lines())
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| SANDBOXD_GIVEN.contains(name))
            .collect();
        lines.push(format!("{program} was given: {given:?}"));
    }
    lines
}

#[test]
#[expect(clippy::too_many_lines, reason = "most of it is the transcript")]
// A tree keeps each entry's mode within the host's umask, but a directory's owner always has
// all three bits and no set-ID or sticky bit: the receiver can always remove what it got.
fn modes_and_stdin() {
    // The umask that the collected modes are within: this test's, whatever the machine's.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o027));
    check(
        Meeting::Socket,
        |sandbox| {
            let mode = |mode: &str| Mode::try_from(mode.to_owned()).unwrap();
            let dir = |path, mode_: &str| Put::Dir(relative(path), mode(mode_));
            let file = |path, mode_: &str, bytes| Put::File(relative(path), mode(mode_), bytes);
            let put = [
                dir("home", "0700"),
                dir("in/tools", "0555"),
                file("in/tools/tool", "0755", b"#!/bin/sh\nwc --lines\n"),
                dir("in/private", "0700"),
                file("in/private/key", "0600", b"k"),
                file("in/prompt", "0444", b"line one\nline two\n"),
                dir("in/open", "0777"),
                file("in/open/shared", "0666", b"s"),
            ];
            sandbox
                .session
                .put(&absolute(&sandbox.root), put, hung())
                .unwrap();
            let script = "cd .. && stat --format='%a %n' home in/tools in/tools/tool in/private \
                          in/private/key in/prompt in/open in/open/shared && \
                          chmod 4755 in/tools/tool && \
                          chmod 1700 in/private && mkdir --mode=0500 in/shut && in/tools/tool";
            let mut launch = sandbox.sh(script, &[]);
            launch.stdin = Some(sandbox.at("in/prompt"));
            let command = sandbox.session.start(launch, hung()).unwrap();
            let exited = sandbox.exit(command, Duration::from_secs(10)).unwrap();
            let mut lines = vec![format!("exited: {exited:?}")];
            let mut missing = sandbox.sh("true", &[]);
            missing.stdin = Some(sandbox.at("in/missing"));
            let started = sandbox.session.start(missing, hung()).map(|_| ());
            lines.push(format!("missing stdin: {}", show_error(sandbox, started)));
            lines.extend(sandbox.collect("log").unwrap());
            sandbox.collect("in").unwrap();
            let collected = sandbox.root.join("collected/in");
            for path in [
                "tools",
                "tools/tool",
                "private",
                "private/key",
                "prompt",
                "shut",
                "open",
                "open/shared",
            ] {
                let metadata = fs::metadata(collected.join(path)).unwrap();
                let mode = metadata.permissions().mode() & 0o7777;
                lines.push(format!("collected {path}: {mode:o}"));
            }
            let removed = fs::remove_dir_all(&collected);
            lines.push(format!("the collected tree removed: {removed:?}"));
            let trees = sandbox.session.trees();
            let again = [Put::File(relative("again"), mode("0644"), b"")];
            let replaced = trees.put(
                &sandbox.at("in/tools"),
                Root::Replaced,
                again,
                (&Machine, hung()),
            );
            let held: Vec<_> = (fs::read_dir(sandbox.root.join("in/tools")).unwrap())
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            lines.push(format!("in/tools replaced: {replaced:?}, holds {held:?}"));
            lines
        },
        &expect![[r#"
            exited: Code(0)
            missing stdin: $ROOT/in/missing: No such file or directory (os error 2)
            log/1.stderr: 
            log/1.stdout: 755 home
            755 in/tools
            755 in/tools/tool
            700 in/private
            600 in/private/key
            444 in/prompt
            777 in/open
            666 in/open/shared
            2
            collected tools: 750
            collected tools/tool: 750
            collected private: 700
            collected private/key: 600
            collected prompt: 440
            collected shut: 700
            collected open: 750
            collected open/shared: 640
            the collected tree removed: Ok(())
            in/tools replaced: Ok(()), holds ["again"]
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

// So that a frame lost, repeated or out of order shows.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|n| u8::try_from(n % 251).unwrap()).collect()
}

#[test]
fn inherited_ignored_child_signal() {
    // Linux reaps children itself when their parent explicitly ignores SIGCHLD.
    let mut command = stdx::process::command("env", PATH_ONLY);
    command.args(["--ignore-signal=CHLD", env!("CARGO_BIN_EXE_sandboxd")]);
    let mut sandbox = Sandbox::start_with(Meeting::Socket, command);
    let launch = sandbox.sh("exit 0", &[]);
    sandbox.session.start(launch, hung()).unwrap();
    let status = exited(&mut sandbox.sandboxd);
    expect!["exit status: 1"].assert_eq(&status.to_string());
}

#[test]
fn freezing() {
    check(
        Meeting::Socket,
        |sandbox| {
            // The shell and both sleeps, so that freezing finds each of them to kill.
            let launch = sandbox.sh("sleep 60 & sleep 60 & wait", &[]);
            let group = sandbox.session.start(launch, hung()).unwrap();
            let timeout = Duration::from_secs(10);
            let running = processes(&sandbox.root, timeout, |found| found.len() == 3);
            sandbox.session.freeze(hung()).unwrap();
            let exited = sandbox.exit(group, Duration::ZERO);
            let mut lines = vec![
                format!("running before freezing: {}", running.len()),
                format!("exited when frozen: {exited:?}"),
            ];
            let after = sandbox.session.start(sandbox.sh("true", &[]), hung());
            lines.push(format!("start after freezing: {}", after.unwrap_err()));
            lines
        },
        &expect![[r#"
            running before freezing: 3
            exited when frozen: Some(Signal(9))
            start after freezing: the sandbox is frozen: start commands before freezing it
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn killing() {
    check(
        Meeting::Socket,
        |sandbox| {
            let launch = sandbox.sh("sleep 60 & sleep 60 & wait", &[]);
            let group = sandbox.session.start(launch, hung()).unwrap();
            let timeout = Duration::from_secs(10);
            let running = processes(&sandbox.root, timeout, |found| found.len() == 3);
            sandbox.session.kill(group, hung()).unwrap();
            let exited = sandbox.exit(group, timeout);
            let left = processes(&sandbox.root, timeout, <[u32]>::is_empty);
            let next = sandbox.session.start(sandbox.sh("true", &[]), hung());
            let next = next.unwrap();
            let next_exited = sandbox.exit(next, timeout);
            let again = sandbox.session.kill(group, hung());
            vec![
                format!("running before the kill: {}", running.len()),
                format!("exited when killed: {exited:?}"),
                format!("left after it: {}", left.len()),
                format!("the next command exited: {next_exited:?}"),
                format!("killing it again: {again:?}"),
            ]
        },
        &expect![[r#"
            running before the kill: 3
            exited when killed: Some(Signal(9))
            left after it: 0
            the next command exited: Some(Code(0))
            killing it again: Ok(())
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn full_sandbox() {
    check(
        Meeting::Socket,
        |sandbox| {
            let launch = sandbox.sh("exec sleep 60", &[]);
            let sleep = sandbox.session.start(launch, hung()).unwrap();
            fs::write(sandbox.root.join("out/kept"), "kept").unwrap();
            // `sandboxd`'s own limit on its user's processes stands in for the sandbox's: either
            // fails a new process or thread alike.
            let pid = sandbox.sandboxd.id().to_string();
            let limited = stdx::process::command("prlimit", PATH_ONLY)
                .args(["--pid", &pid, "--nproc=1"])
                .status()
                .unwrap_or_else(|error| {
                    panic!("`prlimit` didn't run: {error}: install util-linux, which has it")
                });
            assert!(limited.success(), "`prlimit` failed: {limited}");
            let started = sandbox.session.start(sandbox.sh("true", &[]), hung());
            let started = started.map(|_| ());
            assert!(
                started.is_err(),
                "a command started past a limit of 1 process: run the test as a user the kernel \
                 holds to it, not root, and without `CAP_SYS_RESOURCE` or `CAP_SYS_ADMIN`"
            );
            let mut lines = vec![format!("start: {}", show_error(sandbox, started))];
            sandbox.session.freeze(hung()).unwrap();
            let exited = sandbox.exit(sleep, Duration::ZERO);
            lines.push(format!("exited when frozen: {exited:?}"));
            lines.extend(sandbox.collect("out").unwrap());
            lines
        },
        &expect![[r#"
            start: `sh` didn't start: Resource temporarily unavailable (os error 11): fix what the error says
            exited when frozen: Some(Signal(9))
            out/kept: kept
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn refusals() {
    check(
        Meeting::Socket,
        |sandbox| {
            let mut lines = Vec::new();
            let mut missing = sandbox.sh("", &[]);
            missing.argv = Argv::try_from(vec!["/nonexistent/program".to_owned()]).unwrap();
            let started = sandbox.session.start(missing, hung()).map(|_| ());
            lines.push(format!("missing program: {}", show_error(sandbox, started)));
            // Its name quotes its long first argument, each quote five bytes, which the reply cuts.
            let mut long = sandbox.sh("", &[]);
            let word = "'".repeat(20 << 10);
            long.argv = Argv::try_from(vec!["/nonexistent/program".to_owned(), word]).unwrap();
            let started = sandbox.session.start(long, hung()).map(|_| ());
            let said = show_error(sandbox, started);
            lines.push(format!(
                "missing program, a long word: {} bytes",
                said.len()
            ));
            // The role's code can put anything at a command's output paths, such as a link to
            // `sandboxd`'s own standard error, or a FIFO that nothing reads.
            let link = sandbox.sh("echo leaked", &[]);
            std::os::unix::fs::symlink("/proc/self/fd/2", link.stdout.as_str()).unwrap();
            let started = sandbox.session.start(link, hung()).map(|_| ());
            lines.push(format!("stdout a link: {}", show_error(sandbox, started)));
            let fifo = sandbox.sh("true", &[]);
            let made = stdx::process::command("mkfifo", PATH_ONLY)
                .arg(fifo.stdout.as_str())
                .status();
            assert!(made.unwrap().success());
            let started = sandbox.session.start(fifo, hung()).map(|_| ());
            lines.push(format!("stdout a FIFO: {}", show_error(sandbox, started)));
            // Started by name with its own PATH, a missing program is waited for by the standard
            // library itself, which must not race the reaper while another command runs.
            let sleep = sandbox.sh("exec sleep 60", &[]);
            let _running = sandbox.session.start(sleep, hung()).unwrap();
            let mut failures: Vec<String> = (0..1000)
                .map(|_| {
                    let mut by_name = sandbox.sh("", &["PATH=/usr/bin:/bin"]);
                    by_name.argv = Argv::try_from(vec!["no-such-program".to_owned()]).unwrap();
                    let started = sandbox.session.start(by_name, hung()).map(|_| ());
                    show_error(sandbox, started)
                })
                .collect();
            failures.dedup();
            lines.push(format!("missing program by name, 1000 times: {failures:?}"));
            let file = relative("in/file");
            let twice = [
                Put::File(file.clone(), file_mode(), b"first"),
                Put::File(file, file_mode(), b"second"),
            ];
            let put = sandbox.session.put(&absolute(&sandbox.root), twice, hung());
            lines.push(format!("same file twice: {}", show_error(sandbox, put)));
            std::os::unix::fs::symlink("/etc/passwd", sandbox.root.join("out/link")).unwrap();
            lines.push(format!("link: {}", sandbox.collect("out").unwrap_err()));
            lines.push(format!(
                "missing: {}",
                sandbox.collect("missing").unwrap_err()
            ));
            lines
        },
        &expect![[r#"
            missing program: `/nonexistent/program` didn't start: No such file or directory (os error 2): expected a program at `/nonexistent/program`
            missing program, a long word: 3072 bytes
            stdout a link: $ROOT/log/3.stdout: Too many levels of symbolic links (os error 40)
            stdout a FIFO: $ROOT/log/4.stdout: No such device or address (os error 6)
            missing program by name, 1000 times: ["`no-such-program` didn't start: No such file or directory (os error 2): install `no-such-program` on `PATH`"]
            same file twice: in/file: File exists (os error 17)
            link: $ROOT/out/link is neither a directory nor a regular file: collect only those
            missing: $ROOT/missing: No such file or directory (os error 2)
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

fn show_error(sandbox: &Sandbox, outcome: io::Result<()>) -> String {
    sandbox.show(&outcome.unwrap_err())
}

#[test]
fn new_roots() {
    check(
        Meeting::Socket,
        |sandbox| {
            let trees = sandbox.session.trees();
            let root = absolute(&sandbox.root.join("in/fresh/tree"));
            let put = || [Put::Dir(relative("a"), dir_mode())];
            let first = thread::scope(|scope| {
                let put = scope.spawn(|| trees.put(&root, Root::New, put(), (&Machine, hung())));
                put.join().unwrap()
            });
            first.unwrap();
            let made = sandbox.root.join("in/fresh/tree/a").is_dir();
            let again = trees.put(&root, Root::New, put(), (&Machine, hung()));
            let mut lines = vec![
                format!("put, its parents made: {made}"),
                format!("put again: {}", show_error(sandbox, again)),
            ];
            let other = || [Put::Dir(relative("b"), dir_mode())];
            let file = sandbox.root.join("in/file");
            fs::write(&file, "x").unwrap();
            for at in [
                root.clone(),
                absolute(&file),
                absolute(&sandbox.root.join("in/none")),
            ] {
                trees
                    .put(&at, Root::Replaced, other(), (&Machine, hung()))
                    .unwrap();
                let held: Vec<_> = (fs::read_dir(at.as_str()).unwrap())
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect();
                let at = at.as_str().replace(sandbox.root.to_str().unwrap(), "$ROOT");
                lines.push(format!("replaced {at}: holds {held:?}"));
            }
            lines
        },
        &expect![[r#"
            put, its parents made: true
            put again: $ROOT/in/fresh/tree: File exists (os error 17)
            replaced $ROOT/in/fresh/tree: holds ["b"]
            replaced $ROOT/in/file: holds ["b"]
            replaced $ROOT/in/none: holds ["b"]
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn ending_the_session() {
    check(
        Meeting::Socket,
        |sandbox| {
            let launch = sandbox.sh("exec sleep 60", &[]);
            sandbox.session.start(launch, hung()).unwrap();
            let timeout = Duration::from_secs(10);
            let running = processes(&sandbox.root, timeout, |found| !found.is_empty());
            vec![format!("running: {}", running.len())]
        },
        &expect![[r#"
            running: 1
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn over_tcp() {
    check(
        Meeting::Tcp,
        |sandbox| {
            let Gateway::Tcp(_, address) = sandbox.gateway else {
                panic!("the sandbox was to meet the gateway over TCP");
            };
            let foreign = [(SANDBOXD_ATTESTATION, OsStr::new("another"))];
            let unadmitted = sandbox.sandboxd(&[address.to_string().as_ref()], &foreign);
            assert!(ended(unadmitted).starts_with("exit status: 1:"));
            let again = [(SANDBOXD_ATTESTATION, OsStr::new(ATTESTATION))];
            let replayed = sandbox.sandboxd(&[address.to_string().as_ref()], &again);
            assert!(ended(replayed).starts_with("exit status: 1:"));
            Vec::new()
        },
        &expect![[r#"
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn listening() {
    check(
        Meeting::Listen,
        |sandbox| {
            let Gateway::Listen(address) = sandbox.gateway else {
                panic!("the sandbox was to listen");
            };
            assert_eq!(
                TcpStream::connect(address).unwrap_err().kind(),
                io::ErrorKind::ConnectionRefused
            );

            // Wrong grant is turned away without admission; right grant is admitted and served.
            let apart = unlistened();
            let apart_text = apart.to_string();
            let by = unix_seconds(3600);
            let listen = ["--listen", &apart_text, "--by", &by].map(OsStr::new);
            let child = sandbox.sandboxd(&listen, &grant());
            let mut wrong_peer = dialed(apart.into());
            frame::write(
                &mut wrong_peer,
                &json!({ "version": PROTOCOL_VERSION }),
                &[0xaa; 16],
            )
            .unwrap();
            assert!(matches!(read_admission(&mut wrong_peer), Ok(None) | Err(_)));

            let ours: Vec<u8> =
                std::array::from_fn::<u8, 16, _>(|n| u8::try_from(n * 0x11).unwrap()).into();
            let mut right_peer = dialed(apart.into());
            frame::write(
                &mut right_peer,
                &json!({ "version": PROTOCOL_VERSION }),
                &ours,
            )
            .unwrap();
            assert_eq!(
                read_admission(&mut right_peer).unwrap(),
                Some(Admission::Admitted)
            );
            assert!(frame::read::<Value>(&mut right_peer).unwrap().is_some());
            frame::write(&mut right_peer, &HelloReply::Accepted, &[]).unwrap();
            drop(right_peer);
            assert!(ended(child).contains("turned away the peer"));

            // Expired `--by` exits 1 when unclaimed.
            let expired_addr = unlistened().to_string();
            let past = unix_seconds(-60);
            let expired = [&expired_addr, "--listen", "--by", &past].map(OsStr::new);
            assert!(ended(sandbox.sandboxd(&expired, &grant())).starts_with("exit status: 1:"));
            Vec::new()
        },
        &expect![[r#"
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn under_tls() {
    check(
        Meeting::Relayed,
        |_| Vec::new(),
        &expect![[r#"
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

#[test]
fn relay_refusals() {
    let dir = TestDir::new();
    let path = tools(dir.path());
    let (apart, relay) = (unlistened(), SocketAddr::from(unlistened()));
    let (apart_text, relay_text) = (apart.to_string(), relay.to_string());
    let by = unix_seconds(3600);
    let args = [
        "--listen",
        &apart_text,
        "--by",
        &by,
        "--relay",
        &relay_text,
        "--relayed",
        "web",
        "--relayed",
        "db",
    ]
    .map(OsStr::new);
    let child = sandboxd(&path, &args, &grant());
    listened(apart);

    let mut peers = Vec::new();
    for route in [b"cache\n" as &[u8], b"BAD!\n", b"web"] {
        assert_eq!(routed(relay, route, &mut peers), "closed, with no answer");
    }

    let ours: Vec<u8> =
        std::array::from_fn::<u8, 16, _>(|n| u8::try_from(n * 0x11).unwrap()).into();
    let mut peer = dialed(apart.into());
    frame::write(&mut peer, &json!({ "version": PROTOCOL_VERSION }), &ours).unwrap();
    assert_eq!(
        read_admission(&mut peer).unwrap(),
        Some(Admission::Admitted)
    );
    assert!(frame::read::<Value>(&mut peer).unwrap().is_some());
    frame::write(&mut peer, &HelloReply::Accepted, &[]).unwrap();
    drop(peer);

    let said = ended(child);
    assert!(said.starts_with("exit status: 0:"));
    assert!(said.contains("its route names `cache`, which this relay carries nothing to"));
    for peer in &peers {
        assert!(said.contains(peer), "missing peer {peer} in: {said}");
    }
}

fn routed(relay: SocketAddr, route: &[u8], peers: &mut Vec<String>) -> String {
    let mut peer = TcpStream::connect(relay).unwrap();
    peer.set_read_timeout(Some(HUNG)).unwrap();
    peers.push(peer.local_addr().unwrap().to_string());
    peer.write_all(route).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    match peer.read_to_end(&mut answer) {
        Ok(0) => "closed, with no answer".to_owned(),
        answered => format!("{answered:?}: {answer:?}"),
    }
}

fn heard_hello(address: SocketAddr, said: &[u8]) -> bool {
    let mut peer = TcpStream::connect(address).unwrap();
    peer.set_read_timeout(Some(HUNG)).unwrap();
    peer.write_all(said).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    match peer.read_to_end(&mut answer) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("{error}"),
    }
    answer.windows(9).any(|bytes| bytes == b"\"version\"")
}

fn unix_seconds(offset: i64) -> String {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    now.checked_add_signed(offset).unwrap().to_string()
}

fn dialed(address: SocketAddr) -> TcpStream {
    let by = Deadline::after(HUNG);
    let stream = loop {
        match TcpStream::connect(address) {
            Ok(stream) => break stream,
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                assert!(
                    by.remaining().is_some(),
                    "sandboxd never listened: it should listen as it starts"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("{error}"),
        }
    };
    stream.set_read_timeout(Some(HUNG)).unwrap();
    stream.set_write_timeout(Some(HUNG)).unwrap();
    stream
}

#[test]
fn reading_while_collecting() {
    check(
        Meeting::Socket,
        |sandbox| {
            let tree = pattern(4 * MAX_BODY_BYTES);
            fs::write(sandbox.root.join("out/tree"), &tree).unwrap();
            let (mut gateway, sandboxd) = accepting_gateway(sandbox, "fake.sock");
            let frames = collect_and_put(&sandbox.root, &tree);
            let sent = (frames.iter())
                .try_for_each(|(message, body)| frame::write(&mut gateway, message, body));
            let mut lines = match sent {
                Ok(()) => {
                    let mut lines = vec!["the put, while the collect is held: sent".to_owned()];
                    lines.extend(hear_both(&mut gateway, &tree));
                    let put = fs::read(sandbox.root.join("in/put")).unwrap();
                    lines.push(format!("the put's file: intact: {}", put == tree));
                    lines
                }
                Err(error) => vec![format!("the put, while the collect is held: {error}")],
            };
            drop(gateway);
            lines.push(format!("the fake gateway's sandboxd: {}", ended(sandboxd)));
            lines
        },
        &expect![[r#"
            the put, while the collect is held: sent
            the collect: file RelativePath("tree") of 4194304 bytes, intact: true
            the put: done
            the put's file: intact: true
            the fake gateway's sandboxd: exit status: 0
            then Ended { reason: "the owner dropped the session" }
            sandboxd: exit status: 0
            left running: 0"#]],
    );
}

// Without its mode, which the umask decides and `modes_and_stdin` shows.
fn entry_shown(entry: &Entry) -> String {
    match entry {
        Entry::Dir { path, mode: _ } => format!("dir {path:?}"),
        Entry::File {
            path,
            size,
            mode: _,
        } => format!("file {path:?} of {size} bytes"),
    }
}

fn collect_and_put<'a>(root: &Path, bytes: &'a [u8]) -> Vec<(ToSandbox, &'a [u8])> {
    let collect = ToSandbox::Collect {
        stream: 1,
        path: absolute(&root.join("out")),
    };
    let put = ToSandbox::Put {
        stream: 2,
        dir: absolute(&root.join("in")),
        root: Root::Kept,
    };
    let entry = Entry::File {
        path: relative("put"),
        size: bytes.len() as u64,
        mode: file_mode(),
    };
    let mut frames = vec![
        (collect, &[][..]),
        (put, &[]),
        (ToSandbox::Entry { stream: 2, entry }, &[]),
    ];
    let data = bytes.chunks(MAX_BODY_BYTES);
    frames.extend(data.map(|chunk| (ToSandbox::Data { stream: 2 }, chunk)));
    frames.push((ToSandbox::End { stream: 2 }, &[]));
    frames
}

fn hear_both(gateway: &mut UnixStream, tree: &[u8]) -> Vec<String> {
    let (mut entries, mut collected) = (Vec::new(), Vec::new());
    let (mut collect, mut put) = (None, None);
    while collect.is_none() || put.is_none() {
        let (message, body) = match frame::read::<FromSandbox>(gateway) {
            Ok(Some(frame)) => frame,
            Ok(None) => return vec!["sandboxd ended the session".to_owned()],
            Err(error) => return vec![format!("reading the session failed: {error}")],
        };
        match message {
            FromSandbox::Entry { stream: 1, entry } => entries.push(entry_shown(&entry)),
            FromSandbox::Data { stream: 1 } => collected.extend_from_slice(&body),
            FromSandbox::End { stream: 1 } => {
                let intact = collected == tree;
                let entries = entries.join(", ");
                collect = Some(format!("the collect: {entries}, intact: {intact}"));
            }
            FromSandbox::Done { stream: 2 } => put = Some("the put: done".to_owned()),
            other => return vec![format!("sandboxd sent {other:?} out of turn")],
        }
    }
    [collect, put].into_iter().flatten().collect()
}

fn accepting_gateway(sandbox: &Sandbox, name: &str) -> (UnixStream, Child) {
    let (mut connection, sandboxd, _) = fake_gateway(sandbox, name);
    frame::write(&mut connection, &HelloReply::Accepted, &[]).unwrap();
    (connection, sandboxd)
}

fn fake_gateway(sandbox: &Sandbox, name: &str) -> (UnixStream, Child, Value) {
    let socket = sandbox.socket(name);
    let gateway = UnixListener::bind(&socket).unwrap();
    gateway.set_nonblocking(true).unwrap();
    let sandboxd = sandbox.sandboxd(&[socket.as_ref()], &[]);
    // A `sandboxd` that never connects fails the test rather than hang it.
    let by = Deadline::after(HUNG);
    let mut connection = loop {
        match gateway.accept() {
            Ok((connection, _)) => break connection,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    by.remaining().is_some(),
                    "sandboxd never connected: it should connect as it starts"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("{error}"),
        }
    };
    connection.set_nonblocking(false).unwrap();
    connection.set_read_timeout(Some(HUNG)).unwrap();
    connection.set_write_timeout(Some(HUNG)).unwrap();
    let (hello, _) = frame::read::<Value>(&mut connection).unwrap().unwrap();
    (connection, sandboxd, hello)
}

fn sandboxd(path: &OsStr, args: &[&OsStr], env: &[(&str, &OsStr)]) -> Child {
    let mut sandboxd = stdx::process::command(env!("CARGO_BIN_EXE_sandboxd"), PATH_ONLY);
    sandboxd
        .args(args)
        .env("PATH", path)
        .envs(env.iter().copied());
    sandboxd.stderr(Stdio::piped()).spawn().unwrap()
}

// A grant that no gateway of the tests issues, in the variable that holds it.
fn grant() -> [(&'static str, &'static OsStr); 1] {
    [(SANDBOXD_GRANT, OsStr::new(GRANT))]
}

fn ended(mut sandboxd: Child) -> String {
    let status = exited(&mut sandboxd);
    let mut stderr = String::new();
    let mut pipe = sandboxd.stderr.take().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    match stderr.trim_end() {
        "" => status.to_string(),
        why => format!("{status}: {why}"),
    }
}

fn ensure_busybox() {
    let pulled = test_support::ctr()
        .args([
            "images",
            "pull",
            "--platform",
            "linux/amd64",
            "--snapshotter",
            containerd::SNAPSHOTTER,
            test_support::BUSYBOX_IMAGE,
        ])
        .output()
        .unwrap();
    assert!(pulled.status.success(), "{pulled:?}");
}

/// Runs `script` over `session`, in a container whose `sandboxd` became a user, and returns its
/// exit and what it printed, collected into `collected`.
fn as_user(
    session: &mut Session,
    arrivals: &Receiver<Arrival>,
    collected: &Path,
    script: &str,
) -> Vec<String> {
    let dirs = ["home", "log"].map(relative);
    let put = dirs.map(|dir| Put::Dir(dir, dir_mode()));
    session
        .put(&absolute(Path::new("/pumpkin")), put, hung())
        .unwrap();
    let exited = sh_as_user(session, arrivals, script);
    let limits = Limits {
        bytes: 1 << 20,
        entries: 10,
    };
    let log = absolute(Path::new("/pumpkin/log"));
    session.collect(&log, collected, limits, hung()).unwrap();
    let printed = fs::read_to_string(collected.join("out")).unwrap();
    let mut lines = vec![format!("exited: {exited:?}")];
    let printed = printed.lines().map(|line| line.replace('\t', " "));
    lines.extend(printed.map(|line| line.trim_end().to_owned()));
    lines
}

fn sh_as_user(session: &mut Session, arrivals: &Receiver<Arrival>, script: &str) -> ExitStatus {
    let out = absolute(Path::new("/pumpkin/log/out"));
    let launch = Launch {
        argv: Argv::try_from(["sh", "-c", script].map(str::to_owned).to_vec()).unwrap(),
        env: Env::try_from(Vec::new()).unwrap(),
        cwd: absolute(Path::new("/pumpkin/home")),
        stdin: None,
        stdout: out.clone(),
        stderr: out,
    };
    let process = session.start(launch, hung()).unwrap();
    match arrivals.recv_timeout(Duration::from_secs(30)) {
        Ok(Arrival::Exited {
            process: exited,
            status,
        }) if exited == process => status,
        arrived => panic!("the command's exit was to arrive, not {arrived:?}"),
    }
}

// Containers sharing loopback with a custom `/etc/hosts` that resolves each peer's name to a
// distinct 127.0.0.x address. The gateway meets the companion through the relay in `main`.
#[test]
#[ignore = "needs containerd: run cargo xtask live containerd"]
fn relays_to_a_companion() {
    ensure_busybox();
    let scratch = TestDir::new();
    let net = Network::create(scratch.path());
    let dialer = Dialer::new(test_support::edge::client());
    let (Listening { grant }, main) = dialer.issue().unwrap();
    let (relayed, behind) = dialer.relayed(&companion()).unwrap();
    let by = unix_seconds(3600);
    // A container that takes a connection, reads nothing of it and never ends it.
    let deaf = [
        "nc",
        "-l",
        "-s",
        "127.0.0.4",
        "-p",
        "7434",
        "-e",
        "sleep",
        "3600",
    ];
    net.start("deaf", &[], &[], &deaf);
    listened("127.0.0.4:7434".parse().unwrap());
    let relaying = ["--relay", "127.0.0.2:7435", "--relayed", COMPANION];
    let unreached = ["--relayed", "ghost", "--relayed", "deaf"];
    let main_given = [(SANDBOXD_GRANT, grant.digits())];
    let relaying: Vec<&str> = relaying.into_iter().chain(unreached).collect();
    net.run("main", "127.0.0.2", &main_given, &by, &relaying);
    net.run(COMPANION, "127.0.0.3", &given(&relayed), &by, &["--tls"]);
    listened("127.0.0.2:7435".parse().unwrap());
    listened("127.0.0.3:7434".parse().unwrap());
    let listens: SocketAddr = "127.0.0.2:7434".parse().unwrap();
    let relay: SocketAddr = "127.0.0.2:7435".parse().unwrap();
    let (mut within, exits) = met(behind, relay);
    let script = r#"echo "in $(hostname), with key ${SANDBOXD_TLS_KEY-unset}""#;
    let collected = scratch.path().join("companion");
    let mut lines = as_user(&mut within, &exits, &collected, script);
    let (mut own, own_exits) = met(main, listens);
    let collected = scratch.path().join("main");
    lines.extend(as_user(
        &mut own,
        &own_exits,
        &collected,
        "echo in $(hostname)",
    ));
    lines.extend(probe_relay_refusals(relay));
    let still = sh_as_user(&mut within, &exits, "true");
    lines.push(format!("the companion's session, after them: {still:?}"));
    lines.extend(net.told("main"));
    drop(within);
    net.gone(COMPANION);
    lines.push("the companion's container, once its session ended: gone".to_owned());
    drop(own);
    expect![[r#"
        exited: Code(0)
        in companion, with key unset
        exited: Code(0)
        in main
        a second connection to the companion: closed, with no answer
        to a companion that nothing resolves: closed, with no answer
        ended, to one that never ends its own way: closed, with no answer
        a connection that says no route: Ok(0)
        to the companion that nothing resolves, again: closed, with no answer
        the companion's session, after them: Code(0)
        sandboxd: the relay closed the connection from $PEER: a connection to companion `companion` is in flight: expected one at a time, as the gateway opens one session with it
        sandboxd: the relay closed the connection from $PEER: companion `ghost` wasn't reached at ghost:7434: its name didn't resolve: <reason>
        sandboxd: the relay closed the connection from $PEER: it sent no route within 15 s: expected a companion's name and a line feed, as the connection opens
        sandboxd: the relay closed the connection from $PEER: companion `ghost` wasn't reached at ghost:7434: its name didn't resolve: <reason>
        the companion's container, once its session ended: gone"#]].assert_eq(&lines.join("\n"));
}

/// Exercises the relay's refusal paths while a session to `COMPANION` is open.
fn probe_relay_refusals(relay: SocketAddr) -> Vec<String> {
    let mut lines = Vec::new();
    let again = routed(relay, format!("{COMPANION}\n").as_bytes(), &mut Vec::new());
    lines.push(format!("a second connection to the companion: {again}"));
    let ghost = routed(relay, b"ghost\n", &mut Vec::new());
    lines.push(format!("to a companion that nothing resolves: {ghost}"));
    let deaf = routed(relay, b"deaf\n", &mut Vec::new());
    lines.push(format!("ended, to one that never ends its own way: {deaf}"));
    // The one wait on the real clock, for the 15 s that the relay gives a route.
    let mut silent = TcpStream::connect(relay).unwrap();
    silent.set_read_timeout(Some(HUNG)).unwrap();
    let closed = silent.read(&mut [0]).map_err(|error| error.kind());
    lines.push(format!("a connection that says no route: {closed:?}"));
    // Its first connection's thread has long finished, so nothing of it is in flight.
    let ghost = routed(relay, b"ghost\n", &mut Vec::new());
    lines.push(format!(
        "to the companion that nothing resolves, again: {ghost}"
    ));
    lines
}

/// Meets the `sandboxd` that `unreached` was issued for, behind the stand-in edge in front of
/// `at`.
fn met(unreached: Unreached, at: SocketAddr) -> (Session, Receiver<Arrival>) {
    let port = test_support::edge::front(at);
    let endpoint = Endpoint::new(test_support::edge::NAME.to_owned(), port).unwrap();
    test_support::open(
        unreached.at(endpoint),
        hung(),
        test_support::SessionOptions::default(),
    )
    .unwrap()
}

/// Loopback containers for the relay test, with a shared `/etc/hosts` and per-container logs.
/// Dropping removes every container.
struct Network {
    client: containerd::Client,
    image: containerd::ImageInfo,
    prefix: String,
    hosts: PathBuf,
    resolv: PathBuf,
    logs: PathBuf,
}

impl Network {
    fn create(dir: &Path) -> Self {
        let client = containerd::Client::connect(
            &test_support::containerd_socket(),
            &test_support::containerd_namespace(),
        )
        .unwrap();
        let image = client
            .get_image(test_support::BUSYBOX_IMAGE)
            .unwrap()
            .unwrap();
        let root = fs::canonicalize(dir).unwrap();
        let prefix = format!("sandboxd-{}-relays", std::process::id());
        let hosts = root.join("hosts");
        fs::write(
            &hosts,
            format!("127.0.0.1 localhost\n127.0.0.2 main\n127.0.0.3 {COMPANION}\n127.0.0.4 deaf\n"),
        )
        .unwrap();
        fs::set_permissions(&hosts, fs::Permissions::from_mode(0o644)).unwrap();
        let resolv = root.join("resolv.conf");
        fs::write(&resolv, "nameserver 127.0.0.1\n").unwrap();
        fs::set_permissions(&resolv, fs::Permissions::from_mode(0o644)).unwrap();
        let logs = root.join("logs");
        fs::create_dir_all(&logs).unwrap();
        Self {
            client,
            image,
            prefix,
            hosts,
            resolv,
            logs,
        }
    }

    fn container(&self, host: &str) -> String {
        format!("{}-{host}", self.prefix)
    }

    fn log_path(&self, host: &str) -> PathBuf {
        self.logs.join(format!("{host}.log"))
    }

    /// Starts a container named for `host`, listening on `ip:LISTEN_PORT` until `by`.
    fn run(&self, host: &str, ip: &str, given: &[(&str, String)], by: &str, flags: &[&str]) {
        let mount = containerd::BindMount {
            source: AbsolutePath::try_from(test_support::sandboxd().to_str().unwrap().to_owned())
                .unwrap(),
            destination: AbsolutePath::from_static("/.pumpkin/sandboxd"),
            read_only: true,
        };
        let at = format!("{ip}:{LISTEN_PORT}");
        let listening = ["/.pumpkin/sandboxd", &at, "--listen", "--by", by];
        let command: Vec<&str> = listening.into_iter().chain(flags.iter().copied()).collect();
        self.start(host, given, &[mount], &command);
    }

    /// Starts a container named for `host` with its own UTS hostname and log file.
    fn start(
        &self,
        host: &str,
        extra_env: &[(&str, String)],
        extra_mounts: &[containerd::BindMount],
        command: &[&str],
    ) {
        let mut env = self.image.env.clone();
        if !env.iter().any(|entry| entry.starts_with("PATH=")) {
            env.push(
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
            );
        }
        env.extend(
            extra_env
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        );

        let mut mounts = vec![
            containerd::BindMount {
                source: AbsolutePath::try_from(self.hosts.to_str().unwrap().to_owned()).unwrap(),
                destination: AbsolutePath::from_static("/etc/hosts"),
                read_only: true,
            },
            containerd::BindMount {
                source: AbsolutePath::try_from(self.resolv.to_str().unwrap().to_owned()).unwrap(),
                destination: AbsolutePath::from_static("/etc/resolv.conf"),
                read_only: true,
            },
        ];
        mounts.extend(extra_mounts.iter().cloned());

        let spec = containerd::ContainerSpec {
            confinement: containerd::Confinement {
                uid: NonZeroU32::new(1234).unwrap(),
                gid: NonZeroU32::new(1235).unwrap(),
                cpu_millis: NonZeroU64::new(1000).unwrap(),
                cpuset: None,
                memory_bytes: NonZeroU64::new(256 << 20).unwrap(),
                pids_limit: containerd::DEFAULT_PIDS_LIMIT,
                network: containerd::NetworkMode::Namespace(AbsolutePath::from_static(
                    "/proc/self/ns/net",
                )),
            },
            argv: Argv::try_from(
                command
                    .iter()
                    .map(|&arg| arg.to_owned())
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
            cwd: AbsolutePath::root(),
            env,
            mounts,
            cgroups_path: None,
            hostname: Some(host.to_owned()),
            gpus: None,
            shm_bytes: None,
        };

        let config = containerd::RunConfig {
            id: self.container(host),
            image: self.image.name.clone(),
            parent_chain_id: self.image.chain_id.clone(),
            labels: BTreeMap::new(),
            spec,
            log_path: AbsolutePath::try_from(self.log_path(host).to_str().unwrap().to_owned())
                .unwrap(),
            timeout: HUNG,
        };
        self.client.create_and_start(&config).unwrap();
    }

    /// Returns once the container's task has stopped, as `sandboxd` exits when its session ends.
    fn gone(&self, host: &str) {
        let id = self.container(host);
        let by = Deadline::after(HUNG);
        loop {
            let status = self.client.task_status(&id).unwrap();
            let stopped = status.is_none_or(|s| matches!(s.state, containerd::TaskState::Stopped));
            if stopped {
                return;
            }
            assert!(
                by.remaining().is_some(),
                "the container named for {host} still runs: its sandboxd was to exit"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// What the relay in the container named for `host` told of, each peer's address and each
    /// reason of the resolver's masked.
    fn told(&self, host: &str) -> Vec<String> {
        let told = fs::read_to_string(self.log_path(host)).unwrap_or_default();
        let (from, resolved) = ("the connection from ", "didn't resolve: ");
        let masked = told.lines().map(|line| {
            let line = match line.split_once(from) {
                Some((before, rest)) => {
                    let why = rest.split_once(": ").map_or("", |(_peer, why)| why);
                    format!("{before}{from}$PEER: {why}")
                }
                None => line.to_owned(),
            };
            match line.split_once(resolved) {
                Some((before, _reason)) => format!("{before}{resolved}<reason>"),
                None => line,
            }
        });
        masked.collect()
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for host in ["main", COMPANION, "deaf"] {
            let _ = self.client.kill_and_remove(&self.container(host));
        }
    }
}
