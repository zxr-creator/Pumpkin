//! OCI runtime specification builder enforcing Pumpkin's sandbox confinement invariants.

use std::borrow::Cow;
use std::iter;
use std::num::{NonZeroU32, NonZeroU64};

use schema::ir::{AbsolutePath, Argv, MILLIS_PER_CPU};
use schema::sandbox::{PUMPKIN_BYTES, pumpkin_dir};
use serde::Serialize;

use crate::seccomp::{LinuxSeccomp, default_seccomp_x86_64};

pub const DEFAULT_PIDS_LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(4095);

pub const CPU_PERIOD_MICROS: u64 = 100_000;

const MICROS_PER_CPU_MILLI: u64 = CPU_PERIOD_MICROS / MILLIS_PER_CPU;
const _: () = assert!(CPU_PERIOD_MICROS.is_multiple_of(MILLIS_PER_CPU));

pub const READ_ONLY_TMP: &str = "/tmp";

pub const PUMPKIN_TMPFS_BYTES: u64 = PUMPKIN_BYTES;

/// The size of a container's `/dev/shm` unless its spec sets one, 64 MiB, as Docker and
/// containerd give one.
pub const DEFAULT_SHM_BYTES: u64 = 64 << 20;

/// The `args` that the NVIDIA hook takes as a prestart hook, its name first, as the NVIDIA
/// Container Toolkit's own runtime writes them.
const NVIDIA_HOOK_ARGS: [&str; 2] = ["nvidia-container-runtime-hook", "prestart"];

/// The driver's capabilities that a container with GPUs gets: CUDA (`compute`), and `nvidia-smi`
/// and NVML (`utility`), with which `sandboxd` names the GPUs it sees.
const NVIDIA_DRIVER_CAPABILITIES: &str = "compute,utility";

const OCI_VERSION: &str = "1.0.2";

// Default masked paths from containerd (`cachedDefaultLinuxMaskedPaths`):
// https://github.com/containerd/containerd/blob/8a9c72699b5a29daa94cbf1bfe270f1bd1b52d12/pkg/oci/spec.go#L262-L279
const MASKED_PATHS: &[&str] = &[
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
    "/proc/scsi",
];

// Default read-only paths from containerd (`populateDefaultUnixSpec`):
// https://github.com/containerd/containerd/blob/8a9c72699b5a29daa94cbf1bfe270f1bd1b52d12/pkg/oci/spec.go#L196-L202
const READONLY_PATHS: &[&str] = &[
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkMode {
    /// Fresh private network namespace with loopback only.
    None,
    /// Existing persisted network namespace at this host path (e.g. EC2).
    Namespace(AbsolutePath),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindMount {
    pub source: AbsolutePath,
    pub destination: AbsolutePath,
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confinement {
    pub uid: NonZeroU32,
    pub gid: NonZeroU32,
    pub cpu_millis: NonZeroU64,
    pub cpuset: Option<String>,
    pub memory_bytes: NonZeroU64,
    pub pids_limit: NonZeroU32,
    pub network: NetworkMode,
}

/// The NVIDIA GPUs that a container uses, which NVIDIA Container Toolkit's legacy hook gives it.
///
/// The hook runs before the container starts. It reads the devices from the container's
/// environment, mounts them, the driver's libraries and its tools into the container, and lets its
/// cgroup use them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaGpus {
    /// The hook's absolute path on the host, such as `/usr/bin/nvidia-container-runtime-hook`.
    pub hook: AbsolutePath,
    /// The devices, each by its index or UUID as `nvidia-smi` lists it, as
    /// `NVIDIA_VISIBLE_DEVICES` takes them: at least one, none holding `,`.
    pub devices: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerSpec {
    pub confinement: Confinement,
    pub argv: Argv,
    pub cwd: AbsolutePath,
    pub env: Vec<String>,
    pub mounts: Vec<BindMount>,
    pub cgroups_path: Option<String>,
    pub hostname: Option<String>,
    /// The GPUs it uses, if any.
    pub gpus: Option<NvidiaGpus>,
    /// The size of its `/dev/shm`, in bytes; without it, [`DEFAULT_SHM_BYTES`].
    pub shm_bytes: Option<NonZeroU64>,
}

// JSON structs match OCI runtime-spec field names verbatim:
// https://github.com/opencontainers/runtime-spec/blob/92249139eea7161e13745abd4cb6d0ea02a3227a/specs-go/config.go
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OciSpec<'a> {
    oci_version: &'static str,
    process: OciProcess<'a>,
    root: OciRoot,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'a str>,
    mounts: Vec<OciMount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hooks: Option<OciHooks<'a>>,
    linux: OciLinux<'a>,
}

#[derive(Serialize)]
struct OciHooks<'a> {
    prestart: [OciHook<'a>; 1],
}

#[derive(Serialize)]
struct OciHook<'a> {
    path: &'a str,
    args: [&'static str; 2],
}

#[derive(Serialize)]
struct OciRoot {
    path: &'static str,
    readonly: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OciProcess<'a> {
    terminal: bool,
    user: OciUser,
    args: Vec<&'a str>,
    env: Cow<'a, [String]>,
    cwd: &'a str,
    capabilities: OciCapabilities,
    rlimits: [OciRlimit; 1],
    no_new_privileges: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OciUser {
    uid: u32,
    gid: u32,
    additional_gids: &'static [u32],
}

#[derive(Serialize)]
struct OciCapabilities {
    bounding: &'static [&'static str],
    effective: &'static [&'static str],
    inheritable: &'static [&'static str],
    permitted: &'static [&'static str],
    ambient: &'static [&'static str],
}

#[derive(Serialize)]
struct OciRlimit {
    #[serde(rename = "type")]
    kind: &'static str,
    hard: u64,
    soft: u64,
}

#[derive(Serialize)]
struct OciMount {
    destination: String,
    #[serde(rename = "type")]
    kind: &'static str,
    source: String,
    options: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OciLinux<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroups_path: Option<&'a str>,
    namespaces: Vec<OciNamespace<'a>>,
    resources: OciResources<'a>,
    masked_paths: &'static [&'static str],
    readonly_paths: &'static [&'static str],
    seccomp: LinuxSeccomp,
}

#[derive(Serialize)]
struct OciNamespace<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
}

#[derive(Serialize)]
struct OciResources<'a> {
    devices: [OciDeviceCgroup; 1],
    memory: OciMemory,
    cpu: OciCpu<'a>,
    pids: OciPids,
}

#[derive(Serialize)]
struct OciDeviceCgroup {
    allow: bool,
    access: &'static str,
}

#[derive(Serialize)]
struct OciMemory {
    limit: i64,
    swap: i64,
}

#[derive(Serialize)]
struct OciCpu<'a> {
    quota: i64,
    period: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpus: Option<&'a str>,
}

#[derive(Serialize)]
struct OciPids {
    limit: i64,
}

/// Builds a confined OCI runtime specification and serializes it as compact JSON for containerd.
///
/// A spec with [`ContainerSpec::gpus`] runs the NVIDIA hook before the container starts, with the
/// devices in `NVIDIA_VISIBLE_DEVICES`; it fails if it names none, or one that holds `,`.
pub fn build_oci_spec_json(input: &ContainerSpec) -> Result<Vec<u8>, String> {
    let hooks = input.gpus.as_ref().map(|gpus| OciHooks {
        prestart: [OciHook {
            path: gpus.hook.as_str(),
            args: NVIDIA_HOOK_ARGS,
        }],
    });
    let spec = OciSpec {
        oci_version: OCI_VERSION,
        process: build_process(input)?,
        root: OciRoot {
            path: "rootfs",
            readonly: false,
        },
        hostname: input.hostname.as_deref(),
        mounts: build_mounts(&input.confinement, input.shm_bytes, &input.mounts),
        hooks,
        linux: build_linux(&input.confinement, input.cgroups_path.as_deref())?,
    };
    serde_json::to_vec(&spec)
        .map_err(|error| format!("serializing the OCI runtime spec failed: {error}"))
}

fn build_process(input: &ContainerSpec) -> Result<OciProcess<'_>, String> {
    let args = iter::once(input.argv.program())
        .chain(input.argv.args().iter().map(String::as_str))
        .collect();
    let env = match &input.gpus {
        None => Cow::Borrowed(input.env.as_slice()),
        Some(gpus) => Cow::Owned(gpu_env(&input.env, &gpus.devices)?),
    };
    Ok(OciProcess {
        terminal: false,
        user: OciUser {
            uid: input.confinement.uid.get(),
            gid: input.confinement.gid.get(),
            additional_gids: &[],
        },
        args,
        env,
        cwd: input.cwd.as_str(),
        capabilities: OciCapabilities {
            bounding: &[],
            effective: &[],
            inheritable: &[],
            permitted: &[],
            ambient: &[],
        },
        rlimits: [OciRlimit {
            kind: "RLIMIT_CORE",
            hard: 0,
            soft: 0,
        }],
        no_new_privileges: true,
    })
}

/// `env` with the variables that the NVIDIA hook reads in place of any that the image sets, such
/// as `NVIDIA_VISIBLE_DEVICES=all` in NVIDIA's CUDA images, which would give the container every
/// GPU of the host.
fn gpu_env(env: &[String], devices: &[String]) -> Result<Vec<String>, String> {
    if devices.is_empty() || devices.iter().any(|d| d.is_empty() || d.contains(',')) {
        return Err(format!(
            "the GPUs {devices:?} are no list for `NVIDIA_VISIBLE_DEVICES`: name one device at \
             least, each by an index or a UUID without `,`"
        ));
    }
    let replaced = |entry: &&String| {
        ["NVIDIA_VISIBLE_DEVICES=", "NVIDIA_DRIVER_CAPABILITIES="]
            .iter()
            .any(|name| entry.starts_with(name))
    };
    let mut env: Vec<String> = env.iter().filter(|e| !replaced(e)).cloned().collect();
    env.push(format!("NVIDIA_VISIBLE_DEVICES={}", devices.join(",")));
    env.push(format!(
        "NVIDIA_DRIVER_CAPABILITIES={NVIDIA_DRIVER_CAPABILITIES}"
    ));
    Ok(env)
}

fn build_mounts(
    confinement: &Confinement,
    shm_bytes: Option<NonZeroU64>,
    extra: &[BindMount],
) -> Vec<OciMount> {
    let mut mounts = standard_mounts(confinement, shm_bytes);
    mounts.extend(extra.iter().map(build_bind_mount));
    mounts
}

const SHM: &str = "/dev/shm";

// `size=65536k` of `/dev/shm` is `DEFAULT_SHM_BYTES`.
const _: () = assert!(DEFAULT_SHM_BYTES == 65536 << 10);

const STANDARD_MOUNTS: &[(&str, &str, &str, &[&str])] = &[
    ("/proc", "proc", "proc", &["nosuid", "noexec", "nodev"]),
    (
        "/dev",
        "tmpfs",
        "tmpfs",
        &["nosuid", "strictatime", "mode=755", "size=65536k"],
    ),
    (
        "/dev/pts",
        "devpts",
        "devpts",
        &[
            "nosuid",
            "noexec",
            "newinstance",
            "ptmxmode=0666",
            "mode=0620",
            "gid=5",
        ],
    ),
    (
        SHM,
        "tmpfs",
        "shm",
        &["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
    ),
    (
        "/dev/mqueue",
        "mqueue",
        "mqueue",
        &["nosuid", "noexec", "nodev"],
    ),
    (
        "/sys",
        "sysfs",
        "sysfs",
        &["nosuid", "noexec", "nodev", "ro"],
    ),
    (
        "/sys/fs/cgroup",
        "cgroup",
        "cgroup",
        &["nosuid", "noexec", "nodev", "relatime", "ro"],
    ),
    (
        READ_ONLY_TMP,
        "tmpfs",
        "tmpfs",
        &["nosuid", "noexec", "nodev", "ro"],
    ),
];

fn standard_mounts(confinement: &Confinement, shm_bytes: Option<NonZeroU64>) -> Vec<OciMount> {
    let uid_opt = format!("uid={}", confinement.uid.get());
    let gid_opt = format!("gid={}", confinement.gid.get());
    let size_opt = format!("size={PUMPKIN_TMPFS_BYTES}");
    let mut mounts: Vec<OciMount> = STANDARD_MOUNTS
        .iter()
        .map(|&(dest, kind, src, opts)| {
            let options = opts.iter().map(|&opt| match (dest, shm_bytes) {
                (SHM, Some(bytes)) if opt.starts_with("size=") => format!("size={bytes}"),
                _ => opt.to_owned(),
            });
            OciMount {
                destination: dest.to_owned(),
                kind,
                source: src.to_owned(),
                options: options.collect(),
            }
        })
        .collect();
    mounts.push(OciMount {
        destination: pumpkin_dir().as_str().to_owned(),
        kind: "tmpfs",
        source: "tmpfs".to_owned(),
        options: vec![
            "nosuid".to_owned(),
            "nodev".to_owned(),
            "exec".to_owned(),
            uid_opt,
            gid_opt,
            "mode=0755".to_owned(),
            size_opt,
        ],
    });
    mounts
}

fn build_bind_mount(bind: &BindMount) -> OciMount {
    let access = if bind.read_only { "ro" } else { "rw" };
    OciMount {
        destination: bind.destination.as_str().to_owned(),
        kind: "bind",
        source: bind.source.as_str().to_owned(),
        options: vec!["rbind".to_owned(), access.to_owned()],
    }
}

fn build_linux<'a>(
    confinement: &'a Confinement,
    cgroups_path: Option<&'a str>,
) -> Result<OciLinux<'a>, String> {
    let quota = confinement
        .cpu_millis
        .get()
        .checked_mul(MICROS_PER_CPU_MILLI)
        .and_then(|micros| i64::try_from(micros).ok())
        .ok_or_else(|| {
            format!(
                "CPU limit {} cpu_millis exceeds OCI signed 64-bit quota range",
                confinement.cpu_millis
            )
        })?;
    let memory_limit = i64::try_from(confinement.memory_bytes.get()).map_err(|_| {
        format!(
            "memory limit {} bytes exceeds OCI signed 64-bit limit range",
            confinement.memory_bytes
        )
    })?;

    Ok(OciLinux {
        cgroups_path,
        namespaces: build_namespaces(&confinement.network),
        resources: OciResources {
            devices: [OciDeviceCgroup {
                allow: false,
                access: "rwm",
            }],
            // OCI `swap` is memory + swap combined, so `swap == limit` sets `memory.swap.max = 0`:
            // https://github.com/opencontainers/runtime-spec/blob/92249139eea7161e13745abd4cb6d0ea02a3227a/config-linux.md#memory
            memory: OciMemory {
                limit: memory_limit,
                swap: memory_limit,
            },
            cpu: OciCpu {
                quota,
                period: CPU_PERIOD_MICROS,
                cpus: confinement.cpuset.as_deref(),
            },
            pids: OciPids {
                limit: i64::from(confinement.pids_limit.get()),
            },
        },
        masked_paths: MASKED_PATHS,
        readonly_paths: READONLY_PATHS,
        seccomp: default_seccomp_x86_64(),
    })
}

fn build_namespaces(network: &NetworkMode) -> Vec<OciNamespace<'_>> {
    let mut namespaces: Vec<OciNamespace<'_>> = ["pid", "ipc", "uts", "mount", "cgroup"]
        .into_iter()
        .map(|kind| OciNamespace { kind, path: None })
        .collect();
    let net_path = match network {
        NetworkMode::None => None,
        NetworkMode::Namespace(path) => Some(path.as_str()),
    };
    namespaces.push(OciNamespace {
        kind: "network",
        path: net_path,
    });
    namespaces
}
