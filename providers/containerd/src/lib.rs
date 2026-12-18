//! Local `containerd` sandbox provider.
//!
//! Launches each role instance as a confined container with loopback-only networking
//! (`NetworkMode::None`), cgroup v2 CPU/memory/PID/cpuset limits, zero capabilities, seccomp, and
//! read-only bind mounts for `sandboxd`, its [`SocketDial`] directory, optional `sandboxctl`, and
//! role assets from [`AssetCache`]. The provider's [`Settings`] may give a role's sandboxes GPUs,
//! host directories, a network namespace of the operator's, and a larger `/dev/shm`.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::num::NonZeroU64;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use assets::{AssetCache, asset_held};
use containerd::{
    BindMount, Client, Confinement, ContainerSpec, DEFAULT_PIDS_LIMIT, ImageInfo, NetworkMode,
    NvidiaGpus, Platform, RunConfig, TaskState, Version, check_cgroup_v2, check_seccomp,
};
pub use cpus::{CpuList, LEDGERS, Share, Shares, fits, flags, reserve, share};
use provider::{
    Assets, Console, Create, Created, Creator, HeldAsset, ImageRef, Listed, Meeting, Provider,
    PublishError, Ready, Reservation, Role, RunTag, SandboxId, SandboxdRef, Sweep, Undeleted,
};
use schema::ir::{AbsolutePath, Argv, Image, Name};
use schema::sandbox::{RelativePath, SANDBOXCTL_PATH, SANDBOXD_PATH, SOCKET_NAME, SocketDial};
use schema::workflow::{Class, Offers};
use serde_json::json;
pub use settings::{CLASS, Device, Gpus, Mount, RoleSettings, Settings};
use sha2::{Digest as _, Sha256};
use stdx::{Context as _, Deadline};

mod assets;
mod cpus;
mod settings;

pub const HOST: placement::Host = placement::Host {
    policy: placement::Policy {
        classes: placement::Classes::Fixed(
            "run on a containerd host with enough CPU and memory for this role",
        ),
        companions: None,
        asset_path: Some(assets::asset_held),
        gpus: Some(settings::gpu_advice),
    },
    companions: false,
    assets: true,
};

const STARTUP_SECONDS: NonZeroU64 = NonZeroU64::MIN.saturating_add(539);

const GATEWAY_DIR: &str = "/.pumpkin/gateway";

const RUN_LABEL: &str = "pumpkin.run";
const ROLE_LABEL: &str = "pumpkin.role";
const LOG_LABEL: &str = "pumpkin.log";

const DEFAULT_PATH_ENV: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const CONSOLE_TAIL_LINES: usize = 20;
const CONSOLE_READ_CAP: u64 = 64 << 10;

/// Local sandbox provider backed by a `containerd` daemon over its Unix socket.
#[derive(Debug)]
pub struct Containerd {
    client: Arc<Client>,
    ready: Ready,
    cpus: Shares,
    assets: AssetCache,
    logs_dir: PathBuf,
    settings: Settings,
}

impl Containerd {
    /// Checks cgroup v2 (`cpuset` included), seccomp, and host resources, then returns a provider
    /// with `settings`.
    pub fn connect(
        client: Arc<Client>,
        assets: AssetCache,
        logs_dir: PathBuf,
        settings: Settings,
    ) -> Result<Self, String> {
        check_cgroup_v2(true)?;
        check_seccomp()?;
        let version = client.version();
        let memory_bytes = host_memory_bytes()?;
        let id = ledger_id(client.socket(), client.namespace());
        let gpus = settings
            .gpus()
            .map_or_else(Vec::new, |gpus| gpus.devices().to_vec());
        let cpus = Shares::of_machine(Path::new(LEDGERS), &id, gpus)?;
        let flags = cpus::flags()?;
        let classes = (settings.classes().into_iter())
            .map(|(name, gpu)| {
                let offers = HOST.offers(cpus.cpu_millis(), memory_bytes, flags.clone(), gpu);
                (name, offers)
            })
            .collect();
        let ready = ready(client.socket(), client.namespace(), version, classes);
        Ok(Self {
            client,
            ready,
            cpus,
            assets,
            logs_dir,
            settings,
        })
    }

    /// Connects to containerd solely to sweep a run's containers, skipping host confinement checks.
    pub fn reach(socket: &Path, namespace: &str) -> Result<Reached, String> {
        let client = Client::connect(socket, namespace)?;
        Ok(Reached { client })
    }
}

/// Containerd handle reached solely to list and delete a run's containers ([`Containerd::reach`]).
#[derive(Debug)]
pub struct Reached {
    client: Client,
}

impl Sweep for Reached {
    fn delete(&self, run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
        delete(&self.client, run, ids)
    }

    fn list(&self, run: &RunTag) -> Result<Vec<Listed>, String> {
        of_run(&self.client, run)
    }
}

impl Sweep for Containerd {
    fn delete(&self, run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
        delete(&self.client, run, ids)
    }

    fn list(&self, run: &RunTag) -> Result<Vec<Listed>, String> {
        of_run(&self.client, run)
    }
}

impl Provider for Containerd {
    fn ready(&self) -> &Ready {
        &self.ready
    }

    fn reserve(&self, run: &RunTag, phases: &[Vec<Role>]) -> Result<Reservation, String> {
        cpus::reserve(&self.cpus, run, phases)
    }

    fn fits(&self, phases: &[Vec<Role>]) -> Result<(), String> {
        cpus::fits(&self.cpus, phases).map(drop)
    }

    fn publish_image(
        &self,
        image: &Image,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<ImageRef, PublishError> {
        if interrupted() {
            return Err(PublishError::Interrupted);
        }
        let info = self
            .client
            .find_image_by_digest(image.as_str())
            .map_err(PublishError::Failed)?
            .ok_or_else(|| {
                PublishError::Failed(format!(
                    "containerd namespace `{}` has no image {image}: build or import it there, \
                     as Pumpkin pulls none into local containerd",
                    self.client.namespace()
                ))
            })?;
        let expected = Platform::linux_amd64();
        if info.platform != expected {
            return Err(PublishError::Failed(format!(
                "{image} is an image for {}, but local containerd runs {expected}: name an image \
                 for {expected}",
                info.platform
            )));
        }
        Ok(ImageRef::from(info.name))
    }

    fn publish_sandboxd(
        &self,
        path: &Path,
        _interrupted: &dyn Fn() -> bool,
    ) -> Result<SandboxdRef, PublishError> {
        let path = mountable(path, SANDBOXD_PATH).context("publishing `sandboxd` failed")?;
        Ok(SandboxdRef::from(path))
    }

    fn meeting(&self) -> Meeting<'_> {
        Meeting::Local(self)
    }

    fn assets(&self) -> Option<&dyn Assets> {
        Some(&self.assets)
    }

    fn console(&self, run: &RunTag, id: &SandboxId) -> Result<Console, String> {
        let filter = format!("labels.\"{RUN_LABEL}\"=={}", run.as_str());
        let containers = self.client.list_containers(&filter)?;
        let Some(found) = containers.iter().find(|c| c.id == id.as_str()) else {
            return Err(format!(
                "container {} is no sandbox of run {}: name one that the run's list finds",
                id.as_str(),
                run.as_str()
            ));
        };
        let log_path = found.labels.get(LOG_LABEL).map_or_else(
            || self.logs_dir.join(format!("{}.log", id.as_str())),
            PathBuf::from,
        );
        let text = tail_log(&log_path, CONSOLE_TAIL_LINES)?;
        Ok(Console { text })
    }
}

impl Creator<SocketDial> for Containerd {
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
        let role_name = &role.name;

        let deadline = Deadline::at_unix(by.since_epoch());
        let timeout = deadline
            .remaining()
            .ok_or_else(|| "creating container timed out before starting".to_owned())?;

        let info = resolve_image(&self.client, image.as_str())?;
        let share = cpus::share(&self.cpus, run, role, *instance)?;
        let settings = self.settings.role(role_name);
        let gpus = self.gpus(role_name, &share)?;

        let logs_dir = ensure_logs_dir(&self.logs_dir)?;
        let id = format!("{}.{sandbox_name}", run.as_str());
        let log_file = RelativePath::try_from(format!("{id}.log"))?;
        let log_path = logs_dir.join(&log_file);
        let _ = fs::remove_file(log_path.as_str());

        let operator = settings.map_or(&[][..], RoleSettings::mounts);
        let mounts = build_mounts(sandboxd.as_str(), &dial.dir, *ops, assets, operator)?;
        let spec = build_spec(
            &id,
            role,
            &info,
            mounts,
            (*ops, *model),
            Granted {
                cpuset: share.cpus.to_string(),
                gpus,
                network: settings.and_then(RoleSettings::network).cloned(),
                shm_bytes: settings.and_then(RoleSettings::shm_bytes),
            },
        )?;
        let labels = BTreeMap::from([
            (RUN_LABEL.to_owned(), run.as_str().to_owned()),
            (ROLE_LABEL.to_owned(), role_name.to_string()),
            (LOG_LABEL.to_owned(), log_path.as_str().to_owned()),
        ]);

        let config = RunConfig {
            id: id.clone(),
            image: info.name,
            parent_chain_id: info.chain_id,
            labels,
            spec,
            log_path: log_path.clone(),
            timeout,
        };
        if let Err(error) = self.client.create_and_start(&config) {
            let _ = fs::remove_file(log_path.as_str());
            return Err(error);
        }
        Ok(Created {
            id: SandboxId::from(id),
            phases: Vec::new(),
        })
    }
}

impl Containerd {
    /// The GPUs of a sandbox of `role` with `share`, if it holds any.
    fn gpus(&self, role: &Name, share: &Share) -> Result<Option<NvidiaGpus>, String> {
        match (share.gpus.as_slice(), self.settings.gpus()) {
            ([], _) => Ok(None),
            (devices, Some(gpus)) => Ok(Some(NvidiaGpus {
                hook: gpus.hook().clone(),
                devices: devices.iter().map(|d| d.as_str().to_owned()).collect(),
            })),
            (_, None) => Err(format!(
                "role `{role}` holds GPUs, but the provider lists none to hand out: list them in \
                 its `gpus`"
            )),
        }
    }
}

fn build_mounts(
    sandboxd: &str,
    gateway_dir: &Path,
    ops: bool,
    assets: &[HeldAsset],
    operator: &[Mount],
) -> Result<Vec<BindMount>, String> {
    let sandboxd_path = mountable_path(Path::new(sandboxd), SANDBOXD_PATH)?;
    let gateway_path = mountable_path(gateway_dir, GATEWAY_DIR)?;
    let mut mounts = vec![
        BindMount {
            source: sandboxd_path.clone(),
            destination: AbsolutePath::from_static(SANDBOXD_PATH),
            read_only: true,
        },
        BindMount {
            source: gateway_path,
            destination: AbsolutePath::from_static(GATEWAY_DIR),
            read_only: true,
        },
    ];
    if ops {
        mounts.push(BindMount {
            source: sandboxd_path,
            destination: AbsolutePath::from_static(SANDBOXCTL_PATH),
            read_only: true,
        });
    }
    for HeldAsset { path, reference } in assets {
        let source = mountable_path(Path::new(reference.as_str()), path.as_str())?;
        mounts.push(BindMount {
            source,
            destination: AbsolutePath::from(path),
            read_only: true,
        });
    }
    for mount in operator {
        let source = Path::new(mount.source.as_str());
        mounts.push(BindMount {
            source: mountable_path(source, mount.destination.as_str())?,
            destination: mount.destination.clone(),
            read_only: mount.read_only,
        });
    }
    Ok(mounts)
}

/// What a sandbox gets of the host beyond what every sandbox gets: its cores, and what its role's
/// settings give it.
struct Granted {
    cpuset: String,
    gpus: Option<NvidiaGpus>,
    network: Option<AbsolutePath>,
    shm_bytes: Option<NonZeroU64>,
}

fn build_spec(
    id: &str,
    role: &Role,
    info: &ImageInfo,
    mounts: Vec<BindMount>,
    (ops, model): (bool, bool),
    granted: Granted,
) -> Result<ContainerSpec, String> {
    let Granted {
        cpuset,
        gpus,
        network,
        shm_bytes,
    } = granted;
    let mut env = info.env.clone();
    if !env.iter().any(|entry| entry.starts_with("PATH=")) {
        env.push(DEFAULT_PATH_ENV.to_owned());
    }

    let mut command = vec![
        SANDBOXD_PATH.to_owned(),
        format!("{GATEWAY_DIR}/{SOCKET_NAME}"),
    ];
    if ops {
        command.push("--ops".to_owned());
    }
    if model {
        command.push("--model".to_owned());
    }
    let argv = Argv::try_from(command)?;

    Ok(ContainerSpec {
        confinement: Confinement {
            uid: role.user.uid,
            gid: role.user.gid,
            cpu_millis: role.resources.cpu_millis,
            cpuset: Some(cpuset),
            memory_bytes: role.resources.memory_bytes.into(),
            pids_limit: DEFAULT_PIDS_LIMIT,
            network: network.map_or(NetworkMode::None, NetworkMode::Namespace),
        },
        argv,
        cwd: info.working_dir.clone(),
        env,
        mounts,
        cgroups_path: None,
        hostname: Some(id.to_owned()),
        gpus,
        shm_bytes,
    })
}

fn resolve_image(client: &Client, reference: &str) -> Result<ImageInfo, String> {
    if let Some(info) = client.get_image(reference)? {
        return Ok(info);
    }
    if reference.starts_with("sha256:")
        && let Some(info) = client.find_image_by_digest(reference)?
    {
        return Ok(info);
    }
    Err(format!(
        "containerd namespace `{}` has no image `{reference}`",
        client.namespace()
    ))
}

fn ready(
    socket: &Path,
    namespace: &str,
    version: &Version,
    classes: BTreeMap<Name, Offers>,
) -> Ready {
    let class = |offers| Class {
        offers,
        startup_seconds: STARTUP_SECONDS,
        usd_per_hour: None,
    };
    Ready {
        report: json!({
            "runtime": "containerd",
            "socket": socket.display().to_string(),
            "namespace": namespace,
            "version": version.version,
            "revision": version.revision,
            "platform": Platform::linux_amd64().to_string(),
        }),
        classes: (classes.into_iter())
            .map(|(name, offers)| (name, class(offers)))
            .collect(),
    }
}

/// `host`, resolved to the absolute path that a bind mount at `container` names; fails, saying
/// why, if it doesn't exist or isn't UTF-8.
pub fn mountable_path(host: &Path, container: &str) -> Result<AbsolutePath, String> {
    let resolved = host.canonicalize().map_err(|error| {
        format!(
            "{} can't be mounted at {container}: {error}: name a path that exists",
            host.display()
        )
    })?;
    let Some(utf8) = resolved.to_str() else {
        return Err(format!(
            "{} can't be mounted at {container}: name a path of UTF-8",
            host.display()
        ));
    };
    AbsolutePath::try_from(utf8.to_owned())
        .map_err(|why| format!("{} can't be mounted at {container}: {why}", host.display()))
}

fn mountable(host: &Path, container: &str) -> Result<String, String> {
    mountable_path(host, container).map(String::from)
}

fn of_run(client: &Client, run: &RunTag) -> Result<Vec<Listed>, String> {
    let filter = format!("labels.\"{RUN_LABEL}\"=={}", run.as_str());
    let containers = client.list_containers(&filter)?;
    let mut listed = Vec::with_capacity(containers.len());
    for summary in containers {
        let status = client.task_status(&summary.id)?;
        let ended = status.is_none_or(|s| matches!(s.state, TaskState::Stopped));
        listed.push(Listed {
            id: SandboxId::from(summary.id),
            ended,
        });
    }
    Ok(listed)
}

fn delete(client: &Client, run: &RunTag, ids: &[SandboxId]) -> Result<(), Undeleted> {
    let failures = ids.iter().filter_map(|sandbox| {
        let id = sandbox.as_str();
        let removed = client.remove_checked(id, |labels| {
            if labels.get(RUN_LABEL).map(String::as_str) != Some(run.as_str()) {
                return Err(format!(
                    "container {id} is another run's sandbox, not run {}'s, so it was left: name \
                     only the run's own, which its list finds",
                    run.as_str()
                ));
            }
            Ok(labels.get(LOG_LABEL).map(PathBuf::from))
        });
        removed
            .context(format_args!(
                "container {id} is left, as removing it failed"
            ))
            .err()
            .map(|why| (sandbox.clone(), why))
    });
    Undeleted::of(failures.collect())
}

/// This machine's memory, as `/proc/meminfo` gives it.
pub fn host_memory_bytes() -> Result<NonZeroU64, String> {
    let meminfo = fs::read_to_string("/proc/meminfo").context("/proc/meminfo")?;
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib: u64 = rest
            .split_whitespace()
            .next()
            .and_then(|word| word.parse().ok())
            .ok_or_else(|| format!("`/proc/meminfo` has unparseable `MemTotal` line `{line}`"))?;
        let bytes = kib.saturating_mul(1024);
        return NonZeroU64::new(bytes).ok_or_else(|| "`/proc/meminfo` reports 0 memory".to_owned());
    }
    Err("`/proc/meminfo` has no `MemTotal:` entry".to_owned())
}

fn ledger_id(socket: &Path, namespace: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    hasher.update(socket.as_os_str().as_encoded_bytes());
    hasher.update(b"\0");
    hasher.update(namespace.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for &byte in &digest[..8] {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    format!("containerd-{hex}")
}

fn ensure_logs_dir(dir: &Path) -> Result<AbsolutePath, String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .context(dir.display())?;
    fs::set_permissions(dir, Permissions::from_mode(0o700)).context(dir.display())?;
    let canonical = dir.canonicalize().context(dir.display())?;
    let utf8 = canonical
        .to_str()
        .ok_or_else(|| format!("logs directory {} is not valid UTF-8", canonical.display()))?;
    AbsolutePath::try_from(utf8.to_owned()).context(canonical.display())
}

fn tail_log(path: &Path, max_lines: usize) -> Result<String, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    let len = file.metadata().context(path.display())?.len();
    if len > CONSOLE_READ_CAP {
        file.seek(SeekFrom::End(-i64::try_from(CONSOLE_READ_CAP).unwrap_or(0)))
            .context(path.display())?;
    }
    let mut bytes = Vec::new();
    file.take(CONSOLE_READ_CAP)
        .read_to_end(&mut bytes)
        .context(path.display())?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut out = lines[start..].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}
