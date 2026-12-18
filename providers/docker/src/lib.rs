//! Local Docker sandbox provider.
//!
//! Runs each role instance as a container of the local Docker daemon, which it makes, lists and
//! deletes with the `docker` CLI as this user: the role's user, no capabilities, no new privileges,
//! Docker's default seccomp profile, CPU, memory and PID limits, loopback-only networking
//! (`--network none`), and read-only bind mounts for `sandboxd`, its [`SocketDial`] directory,
//! optional `sandboxctl`, and role assets from [`AssetCache`]. The provider's [`Settings`] may give
//! a role's sandboxes GPUs, host directories, a Docker network, and a larger `/dev/shm`. Its images
//! are those that Docker's own BuildKit builds into Docker's image store.

use std::ffi::OsStr;
use std::num::NonZeroU64;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

use containerd::{CPU_PERIOD_MICROS, DEFAULT_PIDS_LIMIT, DEFAULT_SHM_BYTES, READ_ONLY_TMP};
pub use containerd_provider::AssetCache;
use containerd_provider::{LEDGERS, Shares, mountable_path};
use provider::{
    Assets, Console, Create, Created, Creator, HeldAsset, ImageRef, Listed, Meeting, Provider,
    PublishError, Ready, Reservation, Role, RunTag, SandboxId, SandboxdRef, Sweep, Undeleted,
};
use schema::ir::{AbsolutePath, Image, MILLIS_PER_CPU};
use schema::sandbox::{
    PUMPKIN_BYTES, SANDBOXCTL_PATH, SANDBOXD_PATH, SOCKET_NAME, SocketDial, pumpkin_dir,
};
use schema::workflow::Class;
use serde_json::json;
pub use settings::{Device, Gpus, Mount, Network, RoleSettings, Settings};
use sha2::{Digest as _, Sha256};
use stdx::process::{self, Bound, Echo, Environment, Failure, Run};
use stdx::{Context as _, Deadline};

mod settings;

pub const HOST: placement::Host = placement::Host {
    policy: placement::Policy {
        classes: placement::Classes::Fixed(
            "run on a Docker host with enough CPU and memory for this role",
        ),
        companions: None,
        asset_path: Some(containerd_provider::asset_held),
        gpus: Some(settings::gpu_advice),
    },
    companions: false,
    assets: true,
};

const STARTUP_SECONDS: NonZeroU64 = NonZeroU64::MIN.saturating_add(539);

/// Bound on a `docker` command other than a create, which its deadline bounds.
const CALL_TIMEOUT: Duration = Duration::from_mins(2);

const GATEWAY_DIR: &str = "/.pumpkin/gateway";

const RUN_LABEL: &str = "pumpkin.run";
const ROLE_LABEL: &str = "pumpkin.role";

const CONSOLE_TAIL_LINES: &str = "20";

/// What a container's log keeps, as Docker's `json-file` driver bounds it: what `console` reads,
/// and no more of the disk.
const LOG_MAX_SIZE: &str = "max-size=16m";

/// The driver capabilities that a container with GPUs gets: CUDA (`compute`), and `nvidia-smi`
/// and NVML (`utility`), with which `sandboxd` names the GPUs it sees.
const NVIDIA_DRIVER_CAPABILITIES: &str = "compute,utility";

/// Local sandbox provider backed by the local Docker daemon, through the `docker` CLI.
#[derive(Debug)]
pub struct Docker {
    ready: Ready,
    shares: Shares,
    assets: AssetCache,
    settings: Settings,
}

impl Docker {
    /// Checks that Docker answers and reads host resources, then returns a provider with
    /// `settings`.
    pub fn connect(assets: AssetCache, settings: Settings) -> Result<Self, String> {
        let version = docker(
            ["version", "--format", "{{.Server.Version}}"],
            Bound::Within(CALL_TIMEOUT),
        )
        .map_err(|failure| reported("reaching Docker", &failure))?;
        let version = String::from_utf8_lossy(&version.stdout).trim().to_owned();
        let memory_bytes = containerd_provider::host_memory_bytes()?;
        let gpus = settings
            .gpus()
            .map_or_else(Vec::new, |gpus| gpus.devices().to_vec());
        let shares = Shares::of_machine(Path::new(LEDGERS), &ledger_id(), gpus)?;
        let flags = containerd_provider::flags()?;
        let class = |offers| Class {
            offers,
            startup_seconds: STARTUP_SECONDS,
            usd_per_hour: None,
        };
        let classes = (settings.classes().into_iter())
            .map(|(name, gpu)| {
                let offers = HOST.offers(shares.cpu_millis(), memory_bytes, flags.clone(), gpu);
                (name, class(offers))
            })
            .collect();
        let ready = Ready {
            report: json!({
                "runtime": "docker",
                "version": version,
                "prefix": settings.prefix(),
            }),
            classes,
        };
        Ok(Self {
            ready,
            shares,
            assets,
            settings,
        })
    }

    /// Reaches Docker solely to sweep a run's containers.
    pub fn reach() -> Result<Reached, String> {
        docker(
            ["version", "--format", "{{.Server.Version}}"],
            Bound::Within(CALL_TIMEOUT),
        )
        .map_err(|failure| reported("reaching Docker", &failure))?;
        Ok(Reached)
    }
}

/// Docker reached solely to list and delete a run's containers ([`Docker::reach`]).
#[derive(Debug)]
pub struct Reached;

impl Sweep for Reached {
    fn delete(&self, run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
        delete(run, ids)
    }

    fn list(&self, run: &RunTag) -> Result<Vec<Listed>, String> {
        of_run(run)
    }
}

impl Sweep for Docker {
    fn delete(&self, run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
        delete(run, ids)
    }

    fn list(&self, run: &RunTag) -> Result<Vec<Listed>, String> {
        of_run(run)
    }
}

impl Provider for Docker {
    fn ready(&self) -> &Ready {
        &self.ready
    }

    fn reserve(&self, run: &RunTag, phases: &[Vec<Role>]) -> Result<Reservation, String> {
        containerd_provider::reserve(&self.shares, run, phases)
    }

    fn fits(&self, phases: &[Vec<Role>]) -> Result<(), String> {
        containerd_provider::fits(&self.shares, phases).map(drop)
    }

    fn publish_image(
        &self,
        image: &Image,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<ImageRef, PublishError> {
        if interrupted() {
            return Err(PublishError::Interrupted);
        }
        let inspected = docker(
            [
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}}",
                image.as_str(),
            ],
            Bound::Within(CALL_TIMEOUT),
        );
        let platform = match inspected {
            Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            Err(failure) if failure.reported().contains("No such image") => {
                return Err(PublishError::Failed(format!(
                    "Docker has no image {image}: build it into Docker's image store, as Pumpkin \
                     pulls none for a Docker provider"
                )));
            }
            Err(failure) => {
                let what = format!("looking up {image} in Docker");
                return Err(PublishError::Failed(reported(&what, &failure)));
            }
        };
        if platform != "linux/amd64" {
            return Err(PublishError::Failed(format!(
                "{image} is an image for {platform}, but sandboxes run linux/amd64: name an image \
                 for linux/amd64"
            )));
        }
        Ok(ImageRef::from(image.as_str().to_owned()))
    }

    fn publish_sandboxd(
        &self,
        path: &Path,
        _interrupted: &dyn Fn() -> bool,
    ) -> Result<SandboxdRef, PublishError> {
        let path = mountable_path(path, SANDBOXD_PATH).context("publishing `sandboxd` failed")?;
        Ok(SandboxdRef::from(String::from(path)))
    }

    fn meeting(&self) -> Meeting<'_> {
        Meeting::Local(self)
    }

    fn assets(&self) -> Option<&dyn Assets> {
        Some(&self.assets)
    }

    fn console(&self, run: &RunTag, id: &SandboxId) -> Result<Console, String> {
        if run_of(id)?.as_deref() != Some(run.as_str()) {
            return Err(format!(
                "container {} is no sandbox of run {}: name one that the run's list finds",
                id.as_str(),
                run.as_str()
            ));
        }
        let output = docker(
            ["logs", "--tail", CONSOLE_TAIL_LINES, id.as_str()],
            Bound::Within(CALL_TIMEOUT),
        )
        .map_err(|failure| {
            reported(
                &format!("reading container {}'s log", id.as_str()),
                &failure,
            )
        })?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(Console { text })
    }
}

impl Creator<SocketDial> for Docker {
    fn create(&self, create: &Create, dial: SocketDial) -> Result<Created, String> {
        let Create {
            run,
            name: sandbox_name,
            role,
            instance,
            class: _,
            image,
            assets,
            sandboxd,
            ops,
            model,
            hard_end: _,
            by,
        } = create;
        let deadline = Deadline::at_unix(by.since_epoch());
        let share = containerd_provider::share(&self.shares, run, role, *instance)?;
        let settings = self.settings.role(&role.name);
        let id = format!("{}{}.{sandbox_name}", self.settings.prefix(), run.as_str());

        let mut args = Args::default();
        args.words(["run", "--detach", "--pull", "never", "--name", &id]);
        args.pair("--label", format!("{RUN_LABEL}={}", run.as_str()));
        args.pair("--label", format!("{ROLE_LABEL}={}", role.name));
        args.pair("--hostname", sandbox_name.as_str());
        confine(&mut args, role, &share.cpus.to_string());
        let shm_bytes = settings.and_then(RoleSettings::shm_bytes);
        args.pair(
            "--shm-size",
            shm_bytes
                .map_or(DEFAULT_SHM_BYTES, NonZeroU64::get)
                .to_string(),
        );
        let network = settings.and_then(RoleSettings::network);
        args.pair("--network", network.map_or("none", Network::as_str));
        self.gpus(&mut args, role, &share.gpus)?;
        let operator = settings.map_or(&[][..], RoleSettings::mounts);
        mounts(
            &mut args,
            sandboxd.as_str(),
            &dial.dir,
            *ops,
            assets,
            operator,
        )?;
        args.pair("--entrypoint", SANDBOXD_PATH);
        args.word(image.as_str());
        args.word(format!("{GATEWAY_DIR}/{SOCKET_NAME}"));
        if *ops {
            args.word("--ops");
        }
        if *model {
            args.word("--model");
        }

        if let Err(failure) = docker(args.0, Bound::By(deadline)) {
            // `docker run` may have made the container before it failed to start it.
            let left = docker(
                ["rm", "--force", "--volumes", &id],
                Bound::Within(CALL_TIMEOUT),
            );
            let why = reported(&format!("creating container {id}"), &failure);
            return Err(match left {
                Ok(_) => why,
                Err(left) => format!(
                    "{why}; and {}: the run's sweep or `pumpkin reap` removes it",
                    reported(&format!("removing container {id}"), &left)
                ),
            });
        }
        Ok(Created {
            id: SandboxId::from(id),
            phases: Vec::new(),
        })
    }
}

impl Docker {
    /// Gives a sandbox of `role` `devices`, the GPUs it holds, if any.
    fn gpus(&self, args: &mut Args, role: &Role, devices: &[Device]) -> Result<(), String> {
        if devices.is_empty() {
            return Ok(());
        }
        if self.settings.gpus().is_none() {
            return Err(format!(
                "role `{}` holds GPUs, but the provider lists none to hand out: list them in its \
                 `gpus`",
                role.name
            ));
        }
        let devices: Vec<&str> = devices.iter().map(Device::as_str).collect();
        let devices = devices.join(",");
        // Quoted, for Docker reads `--gpus` as comma-separated fields.
        args.pair("--gpus", format!("\"device={devices}\""));
        // In place of any that the image sets, such as `all` in NVIDIA's CUDA images.
        args.pair("--env", format!("NVIDIA_VISIBLE_DEVICES={devices}"));
        args.pair(
            "--env",
            format!("NVIDIA_DRIVER_CAPABILITIES={NVIDIA_DRIVER_CAPABILITIES}"),
        );
        Ok(())
    }
}

/// The words of a `docker` command.
#[derive(Default)]
struct Args(Vec<String>);

impl Args {
    fn word(&mut self, word: impl Into<String>) {
        self.0.push(word.into());
    }

    fn words<const N: usize>(&mut self, words: [&str; N]) {
        self.0.extend(words.map(str::to_owned));
    }

    fn pair(&mut self, flag: &str, value: impl Into<String>) {
        self.0.extend([flag.to_owned(), value.into()]);
    }
}

/// Confines a sandbox of `role` on `cpuset` as every sandbox is: the role's user, no
/// capabilities, no new privileges, Docker's default seccomp profile, its CPU, memory and PID
/// limits, no core dumps, a private IPC namespace, a read-only empty `/tmp`, and Pumpkin's own
/// directory, as the containerd provider's are.
fn confine(args: &mut Args, role: &Role, cpuset: &str) {
    let (uid, gid) = (role.user.uid, role.user.gid);
    args.pair("--user", format!("{uid}:{gid}"));
    args.pair("--cap-drop", "ALL");
    args.pair("--security-opt", "no-new-privileges");
    args.pair("--pids-limit", DEFAULT_PIDS_LIMIT.to_string());
    args.pair("--ulimit", "core=0");
    args.pair("--ipc", "private");
    let quota = role.resources.cpu_millis.get() * (CPU_PERIOD_MICROS / MILLIS_PER_CPU);
    args.pair("--cpu-period", CPU_PERIOD_MICROS.to_string());
    args.pair("--cpu-quota", quota.to_string());
    args.pair("--cpuset-cpus", cpuset);
    // Equal, so that the sandbox gets no swap.
    let memory_bytes = role.resources.memory_bytes.get().to_string();
    args.pair("--memory", memory_bytes.clone());
    args.pair("--memory-swap", memory_bytes);
    args.pair("--tmpfs", format!("{READ_ONLY_TMP}:ro,nosuid,noexec,nodev"));
    args.pair(
        "--tmpfs",
        format!(
            "{}:rw,nosuid,nodev,exec,uid={uid},gid={gid},mode=0755,size={PUMPKIN_BYTES}",
            pumpkin_dir()
        ),
    );
    args.pair("--log-driver", "json-file");
    args.pair("--log-opt", LOG_MAX_SIZE);
}

/// Binds `sandboxd`, the gateway's socket directory, `sandboxctl` if the role makes ops, its
/// assets and the operator's mounts, each read-only but for a read-write mount of the operator's.
fn mounts(
    args: &mut Args,
    sandboxd: &str,
    gateway_dir: &Path,
    ops: bool,
    assets: &[HeldAsset],
    operator: &[Mount],
) -> Result<(), String> {
    let mut bind = |source: AbsolutePath, destination: &str, read_only: bool| {
        // Docker reads `--mount` as comma-separated fields, which a path could split.
        if [source.as_str(), destination]
            .iter()
            .any(|path| path.contains([',', '"', '\n']))
        {
            return Err(format!(
                "{source} can't be mounted at {destination}: name paths without `,`, `\"` or a \
                 newline, which Docker would split"
            ));
        }
        let access = if read_only { ",readonly" } else { "" };
        args.pair(
            "--mount",
            format!("type=bind,source={source},target={destination}{access}"),
        );
        Ok(())
    };
    let sandboxd = mountable_path(Path::new(sandboxd), SANDBOXD_PATH)?;
    bind(sandboxd.clone(), SANDBOXD_PATH, true)?;
    bind(mountable_path(gateway_dir, GATEWAY_DIR)?, GATEWAY_DIR, true)?;
    if ops {
        bind(sandboxd, SANDBOXCTL_PATH, true)?;
    }
    for HeldAsset { path, reference } in assets {
        let source = mountable_path(Path::new(reference.as_str()), path.as_str())?;
        bind(source, path.as_str(), true)?;
    }
    for mount in operator {
        let destination = mount.destination.as_str();
        let source = mountable_path(Path::new(mount.source.as_str()), destination)?;
        bind(source, destination, mount.read_only)?;
    }
    Ok(())
}

/// Runs `docker` with `args` as this user, within `bound`, and gives its output if it exits with 0.
fn docker<I, S>(args: I, bound: Bound) -> Result<Output, Failure>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    // Inherited, so that `docker` finds its daemon and configuration as this user's other
    // commands do.
    let mut command = process::command("docker", Environment::Inherited);
    command.args(args);
    process::run(&mut command, Run::new(bound, Echo::Silent))
}

fn reported(what: &str, failure: &Failure) -> String {
    format!("{what} failed: {failure}")
}

/// The run that container `id` is a sandbox of, by its label, if it exists; `Some("")` for a
/// container without the label.
fn run_of(id: &SandboxId) -> Result<Option<String>, String> {
    let format = format!("{{{{index .Config.Labels \"{RUN_LABEL}\"}}}}");
    let inspected = docker(
        ["container", "inspect", "--format", &format, id.as_str()],
        Bound::Within(CALL_TIMEOUT),
    );
    match inspected {
        Ok(output) => Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )),
        Err(failure) if failure.reported().contains("No such container") => Ok(None),
        Err(failure) => Err(reported(
            &format!("inspecting container {}", id.as_str()),
            &failure,
        )),
    }
}

fn of_run(run: &RunTag) -> Result<Vec<Listed>, String> {
    let output = docker(
        [
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            &format!("label={RUN_LABEL}={}", run.as_str()),
            "--format",
            "{{.Names}}\t{{.State}}",
        ],
        Bound::Within(CALL_TIMEOUT),
    )
    .map_err(|failure| {
        reported(
            &format!("listing run {}'s containers", run.as_str()),
            &failure,
        )
    })?;
    let text = String::from_utf8_lossy(&output.stdout);
    let listed = text.lines().filter(|line| !line.is_empty()).map(|line| {
        let (name, state) = line.split_once('\t').unwrap_or((line, ""));
        Listed {
            id: SandboxId::from(name.to_owned()),
            ended: matches!(state, "exited" | "dead"),
        }
    });
    Ok(listed.collect())
}

fn delete(run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
    let failures = ids.iter().filter_map(|sandbox| {
        let id = sandbox.as_str();
        let removed = match run_of(sandbox) {
            Ok(None) => Ok(()),
            Ok(Some(of)) if of == run.as_str() => docker(
                ["rm", "--force", "--volumes", id],
                Bound::Within(CALL_TIMEOUT),
            )
            .map(drop)
            .map_err(|failure| reported(&format!("removing container {id}"), &failure)),
            Ok(Some(_)) => Err(format!(
                "container {id} is another run's sandbox, not run {}'s, so it was left: name only \
                 the run's own, which its list finds",
                run.as_str()
            )),
            Err(error) => Err(error),
        };
        removed
            .context(format_args!("container {id} is left"))
            .err()
            .map(|why| (sandbox.clone(), why))
    });
    Undeleted::of(failures.collect())
}

/// The ledger that this machine's Docker providers reserve cores and GPUs in, one for the Docker
/// daemon that `DOCKER_HOST` names, or the default one.
fn ledger_id() -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let host = std::env::var("DOCKER_HOST").unwrap_or_default();
    let digest = Sha256::digest(host.as_bytes());
    let mut hex = String::with_capacity(16);
    for &byte in &digest[..8] {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    format!("docker-{hex}")
}
