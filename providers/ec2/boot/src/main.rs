//! Boots a sandbox on its EC2 instance: reads the `Start` in user data ([`USER_DATA_FILE`]),
//! configures an isolated network namespace with `nftables` egress lockdown, fetches the `IMDSv2`
//! identity document, pulls the role's image via containerd's gRPC API, and runs `sandboxd` as
//! PID 1 until the container exits.

#![expect(
    clippy::print_stderr,
    reason = "a command line it can't run is reported on its standard error"
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::SocketAddrV4;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{self, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;
use std::{env, fmt};

use containerd::{
    BindMount, Client, Confinement, ContainerSpec, DEFAULT_PIDS_LIMIT, DEFAULT_SOCKET, NetworkMode,
    Platform, PullAuth, RunConfig, check_cgroup_v2, check_seccomp,
};
use ec2_boot::{
    ATTESTATION_DIR, CONSOLE_PREFIX, CONTAINERD_NAMESPACE, Identity, Start, USER_DATA_FILE,
    start_in,
};
use schema::ir::{AbsolutePath, Argv};
use schema::sandbox::{SANDBOXCTL_PATH, SANDBOXD_ATTESTATION, SANDBOXD_PATH};
use stdx::process::{self, Bound, Echo, Environment, Run, command, printed};
use stdx::{Context as _, Deadline};

// The instance's metadata service, reachable by the instance host and dropped for the container.
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
const METADATA: &str = "http://169.254.169.254/latest";
const TOKEN_TTL_SECONDS: u32 = 60;
const METADATA_TIMEOUT_SECONDS: u32 = 10;

const HOST_DIR: &str = "opt/pumpkin";
const CONTAINER: &str = "pumpkin-sandbox";
const NETNS_NAME: &str = "pumpkin-sandbox";
const NETNS_PATH: &str = "/run/netns/pumpkin-sandbox";
const VETH_HOST: &str = "veth-pk";
const HOST_IP_CIDR: &str = "10.88.0.1/30";
const HOST_IP: &str = "10.88.0.1";
const SANDBOX_IP_CIDR: &str = "10.88.0.2/30";
const SANDBOX_IP: &str = "10.88.0.2";

const DEFAULT_PATH_ENV: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const SANDBOX_LOG: &str = "sandbox.log";
const LAST_LINES: usize = 20;
const LOG_READ_CAP: u64 = 64 << 10;

fn main() -> ExitCode {
    // `stdx::process` reads each command's output on threads of its own.
    stdx::abort_on_panic();
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if args == ["stop"] {
        return stop();
    }
    if args != ["start"] {
        eprintln!(
            "ec2-boot: the command line is {args:?}: expected `ec2-boot start` or `ec2-boot stop`, \
             with a start in {USER_DATA_FILE}"
        );
        return ExitCode::from(2);
    }
    let mut started_container = false;
    let outcome = start(&mut started_container);
    end(started_container, &outcome)
}

fn stop() -> ExitCode {
    if let Ok(client) = Client::connect(Path::new(DEFAULT_SOCKET), CONTAINERD_NAMESPACE) {
        let _ = client.kill_and_remove(CONTAINER);
    }
    ExitCode::SUCCESS
}

fn start(started_container: &mut bool) -> Result<(), String> {
    let Start {
        hard_end_unix_seconds,
        pulls_by_unix_seconds,
        role_image,
        sandboxd_image: _,
        user,
        resources,
        credential_helper,
        gateway,
        ops,
        model,
    } = read_start()?;
    let hard_end = Deadline::at_unix(Duration::from_secs(hard_end_unix_seconds));
    let pulls_by = Deadline::at_unix(Duration::from_secs(pulls_by_unix_seconds));

    setup_network(pulls_by)?;
    lock_down(gateway, pulls_by)?;
    let (resolv_conf, hosts_file) = write_network_files()?;
    let identity = identity(pulls_by)?;

    check_cgroup_v2(false)?;
    check_seccomp()?;
    let client = Client::connect(Path::new(DEFAULT_SOCKET), CONTAINERD_NAMESPACE)?;
    say(format_args!("containerd {}", client.version().version));
    let info = pull_role_image(&client, &role_image, credential_helper, pulls_by)?;

    let sandboxd = absolute(&host_sandboxd())?;
    if !Path::new(sandboxd.as_str()).is_file() {
        return Err(format!(
            "{sandboxd} is missing: expected `extract-boot.py` to extract `sandboxd`"
        ));
    }

    let timeout = pulls_by
        .remaining()
        .ok_or_else(|| "boot deadline passed before starting container".to_owned())?;
    let config = build_run_config(ContainerLaunch {
        info,
        identity: &identity,
        user: &user,
        resources: &resources,
        sandboxd: &sandboxd,
        resolv_conf,
        hosts_file,
        gateway,
        ops,
        model,
        timeout,
    })?;
    client.create_and_start(&config)?;
    *started_container = true;
    say(format_args!("container {CONTAINER} started"));

    // Replace the boot unit's startup deadline with the run's hard end.
    power_off_at(hard_end_unix_seconds, pulls_by)?;
    let remaining = hard_end
        .remaining()
        .ok_or_else(|| "hard end passed before waiting on container".to_owned())?;
    let status = client.wait_task(CONTAINER, remaining)?;
    say(format_args!(
        "container {CONTAINER} exited with status {status}"
    ));
    Ok(())
}

fn pull_role_image(
    client: &Client,
    role_image: &str,
    credential_helper: Option<String>,
    pulls_by: Deadline,
) -> Result<containerd::ImageInfo, String> {
    let expected_platform = Platform::linux_amd64();
    let auth = credential_helper.map(PullAuth::CredentialHelper);
    let pull_timeout = pulls_by
        .remaining()
        .ok_or_else(|| "pull deadline passed before pulling role image".to_owned())?;
    let info = client.pull_image(
        role_image,
        &expected_platform,
        auth.as_ref(),
        false,
        pull_timeout,
    )?;
    if info.platform != expected_platform {
        return Err(format!(
            "{role_image} is an image for {}, expected {expected_platform}",
            info.platform
        ));
    }
    say(format_args!("pulled {role_image}: {}", info.digest));
    Ok(info)
}

struct ContainerLaunch<'a> {
    info: containerd::ImageInfo,
    identity: &'a Identity,
    user: &'a schema::ir::User,
    resources: &'a schema::workflow::Resources,
    sandboxd: &'a AbsolutePath,
    resolv_conf: AbsolutePath,
    hosts_file: AbsolutePath,
    gateway: SocketAddrV4,
    ops: bool,
    model: bool,
    timeout: Duration,
}

fn build_run_config(launch: ContainerLaunch<'_>) -> Result<RunConfig, String> {
    let ContainerLaunch {
        info,
        identity,
        user,
        resources,
        sandboxd,
        resolv_conf,
        hosts_file,
        gateway,
        ops,
        model,
        timeout,
    } = launch;
    let attestation_json =
        serde_json::to_string(identity).context("encoding instance identity as JSON failed")?;
    let mut env = info.env;
    if !env.iter().any(|entry| entry.starts_with("PATH=")) {
        env.push(DEFAULT_PATH_ENV.to_owned());
    }
    env.push(format!("{SANDBOXD_ATTESTATION}={attestation_json}"));

    let mounts = build_mounts(sandboxd, resolv_conf, hosts_file, ops);
    let mut command = vec![SANDBOXD_PATH.to_owned(), gateway.to_string()];
    if ops {
        command.push("--ops".to_owned());
    }
    if model {
        command.push("--model".to_owned());
    }
    let argv = Argv::try_from(command)?;

    let log_path = absolute(&sandbox_log())?;
    let spec = ContainerSpec {
        confinement: Confinement {
            uid: user.uid,
            gid: user.gid,
            cpu_millis: resources.cpu_millis,
            cpuset: None,
            memory_bytes: resources.memory_bytes.into(),
            pids_limit: DEFAULT_PIDS_LIMIT,
            network: NetworkMode::Namespace(AbsolutePath::from_static(NETNS_PATH)),
        },
        argv,
        cwd: info.working_dir,
        env,
        mounts,
        cgroups_path: None,
        hostname: Some(CONTAINER.to_owned()),
        gpus: None,
        shm_bytes: None,
    };
    Ok(RunConfig {
        id: CONTAINER.to_owned(),
        image: info.name,
        parent_chain_id: info.chain_id,
        labels: BTreeMap::new(),
        spec,
        log_path,
        timeout,
    })
}

fn build_mounts(
    sandboxd: &AbsolutePath,
    resolv_conf: AbsolutePath,
    hosts_file: AbsolutePath,
    ops: bool,
) -> Vec<BindMount> {
    let mut mounts = vec![
        BindMount {
            source: sandboxd.clone(),
            destination: AbsolutePath::from_static(SANDBOXD_PATH),
            read_only: true,
        },
        BindMount {
            source: resolv_conf,
            destination: AbsolutePath::from_static("/etc/resolv.conf"),
            read_only: true,
        },
        BindMount {
            source: hosts_file,
            destination: AbsolutePath::from_static("/etc/hosts"),
            read_only: true,
        },
    ];
    if ops {
        mounts.push(BindMount {
            source: sandboxd.clone(),
            destination: AbsolutePath::from_static(SANDBOXCTL_PATH),
            read_only: true,
        });
    }
    mounts
}

fn end(started_container: bool, outcome: &Result<(), String>) -> ExitCode {
    match outcome {
        Ok(()) => say("the boot ended"),
        Err(error) => say(format_args!("the boot failed: {error}")),
    }
    if started_container {
        match tail_log(&sandbox_log(), LAST_LINES) {
            Ok(text) => {
                for line in text.lines() {
                    say(format_args!("sandboxd: {line}"));
                }
            }
            Err(error) => say(format_args!(
                "the container's last lines can't be read: {error}"
            )),
        }
    }
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn read_start() -> Result<Start, String> {
    let dir = run_dir();
    if dir.exists() {
        fs::set_permissions(&dir, Permissions::from_mode(0o700))
            .context(format_args!("setting mode on {} failed", dir.display()))?;
    } else {
        let made = DirBuilder::new().mode(0o700).create(&dir);
        made.context(format_args!("making {} failed", dir.display()))?;
    }
    let file = Path::new(USER_DATA_FILE.trim_start_matches('/'));
    let text =
        fs::read_to_string(file).context(format_args!("reading {} failed", file.display()))?;
    start_in(&text)
        .map_err(|why| format!("the user data in {} can't be read: {why}", file.display()))
}

fn setup_network(by: Deadline) -> Result<(), String> {
    let ip_cmds: &[&[&str]] = &[
        &["netns", "add", NETNS_NAME],
        &[
            "link", "add", VETH_HOST, "type", "veth", "peer", "name", "eth0", "netns", NETNS_NAME,
        ],
        &["address", "add", HOST_IP_CIDR, "dev", VETH_HOST],
        &["link", "set", "dev", VETH_HOST, "up"],
        &[
            "netns", "exec", NETNS_NAME, "ip", "link", "set", "dev", "lo", "up",
        ],
        &[
            "netns",
            "exec",
            NETNS_NAME,
            "ip",
            "address",
            "add",
            SANDBOX_IP_CIDR,
            "dev",
            "eth0",
        ],
        &[
            "netns", "exec", NETNS_NAME, "ip", "link", "set", "dev", "eth0", "up",
        ],
        &[
            "netns", "exec", NETNS_NAME, "ip", "route", "add", "default", "via", HOST_IP,
        ],
    ];
    for args in ip_cmds {
        let mut cmd = command("ip", Environment::Inherited);
        stdout(cmd.args(*args), silently(by).named("ip"))?;
    }
    let forward = Path::new("/proc/sys/net/ipv4/ip_forward");
    fs::write(forward, b"1\n").context(format_args!("enabling {} failed", forward.display()))?;
    Ok(())
}

fn write_network_files() -> Result<(AbsolutePath, AbsolutePath), String> {
    let resolv = absolute(&run_dir().join("resolv.conf"))?;
    let hosts = absolute(&run_dir().join("hosts"))?;
    fs::write(resolv.as_str(), "nameserver 127.0.0.1\n").context(&resolv)?;
    fs::set_permissions(resolv.as_str(), Permissions::from_mode(0o644)).context(&resolv)?;
    fs::write(hosts.as_str(), "127.0.0.1 localhost\n").context(&hosts)?;
    fs::set_permissions(hosts.as_str(), Permissions::from_mode(0o644)).context(&hosts)?;
    Ok((resolv, hosts))
}

fn power_off_at(at_unix_seconds: u64, by: Deadline) -> Result<(), String> {
    let micros = Duration::from_secs(at_unix_seconds).as_micros().to_string();
    let call = [
        "call",
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "ScheduleShutdown",
        "st",
        "poweroff",
        &micros,
    ];
    let mut busctl = command("busctl", Environment::Inherited);
    stdout(busctl.args(call), silently(by).named("busctl call")).map(drop)
}

fn lock_down(gateway: SocketAddrV4, by: Deadline) -> Result<(), String> {
    let (ip, port) = (gateway.ip(), gateway.port());
    // Containers reach the gateway TCP endpoint alone; all other IPv4/IPv6 forward and host input
    // traffic from `veth-pk`, as well as unsolicited inbound traffic toward `veth-pk`, is dropped.
    // Outbound NAT masquerades `10.88.0.2` behind the instance's ENI address.
    let rules = format!(
        "table inet pumpkin {{
    chain forward {{
        type filter hook forward priority filter - 10; policy accept;
        iifname \"{VETH_HOST}\" ip daddr {ip} tcp dport {port} accept
        iifname \"{VETH_HOST}\" drop
        oifname \"{VETH_HOST}\" ct state established,related accept
        oifname \"{VETH_HOST}\" drop
    }}
    chain input {{
        type filter hook input priority filter - 10; policy accept;
        iifname \"{VETH_HOST}\" drop
    }}
}}
table ip pumpkin_nat {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {SANDBOX_IP} oifname != \"{VETH_HOST}\" masquerade
    }}
}}
"
    );
    let mut nft = command("nft", Environment::Inherited);
    let loaded = silently(by).input(rules.as_bytes());
    stdout(nft.args(["--file", "-"]), loaded).map(drop)
}

fn identity(by: Deadline) -> Result<Identity, String> {
    let max_time = METADATA_TIMEOUT_SECONDS.to_string();
    let curl = |args: &[&str]| {
        let mut curl = command("curl", Environment::Inherited);
        let options = [
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            &max_time,
        ];
        curl.args(options).args(args);
        let output = process::run(&mut curl, silently(by).named("curl"));
        let output = output.map_err(|failure| failure.to_string())?;
        String::from_utf8(output.stdout)
            .map_err(|error| format!("`curl` printed what isn't UTF-8: {}", error.utf8_error()))
    };
    let ttl = format!("X-aws-ec2-metadata-token-ttl-seconds: {TOKEN_TTL_SECONDS}");
    let token = curl(&[
        "--request",
        "PUT",
        "--header",
        &ttl,
        &format!("{METADATA}/api/token"),
    ]);
    let token = token.context("getting the instance metadata's token failed")?;
    let header = format!("X-aws-ec2-metadata-token: {token}");
    let read = |name: &str, what: &str| {
        let url = format!("{METADATA}/dynamic/instance-identity/{name}");
        let read = curl(&["--header", &header, &url]);
        read.context(format_args!(
            "reading the instance's identity {what} failed"
        ))
    };
    let identity = Identity {
        document: read("document", "document")?,
        signature: read("signature", "document's signature")?,
    };
    say("read the instance's identity document");
    Ok(identity)
}

fn run_dir() -> PathBuf {
    PathBuf::from(ATTESTATION_DIR.trim_start_matches('/'))
}

fn host_sandboxd() -> PathBuf {
    Path::new(HOST_DIR).join("sandboxd")
}

fn sandbox_log() -> PathBuf {
    run_dir().join(SANDBOX_LOG)
}

fn absolute(path: &Path) -> Result<AbsolutePath, String> {
    let abs =
        path::absolute(path).context(format_args!("making {} absolute failed", path.display()))?;
    let utf8 = abs
        .to_str()
        .ok_or_else(|| format!("path {} is not valid UTF-8", abs.display()))?;
    AbsolutePath::try_from(utf8.to_owned()).context(abs.display())
}

fn tail_log(path: &Path, max_lines: usize) -> Result<String, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    let len = file.metadata().context(path.display())?.len();
    if len > LOG_READ_CAP {
        file.seek(SeekFrom::End(-i64::try_from(LOG_READ_CAP).unwrap_or(0)))
            .context(path.display())?;
    }
    let mut bytes = Vec::new();
    file.take(LOG_READ_CAP)
        .read_to_end(&mut bytes)
        .context(path.display())?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    Ok(lines[start..].join("\n"))
}

fn stdout(command: &mut Command, how: Run<'_>) -> Result<String, String> {
    printed(process::run(command, how).map_err(|failure| failure.to_string())?)
}

fn silently(by: Deadline) -> Run<'static> {
    Run::new(Bound::By(by), Echo::Silent)
}

fn say(text: impl fmt::Display) {
    let mut console = io::stdout().lock();
    for line in text.to_string().lines() {
        let _ = writeln!(console, "{CONSOLE_PREFIX} {line}");
    }
}
