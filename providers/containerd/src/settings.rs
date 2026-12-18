//! The settings of a provider of kind `containerd`, `[providers.<name>.containerd]`: the GPUs that
//! it may hand out, and what each role's sandboxes get of the host beside what every sandbox gets.
//! Without them, a sandbox gets no GPU, no host directory and loopback-only networking.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use schema::ir::{AbsolutePath, Gpu, GpuModel, Name};
use schema::workflow::Workflow;
use serde::Deserialize;

/// The class of sandbox without a GPU, which a provider always offers.
pub const CLASS: Name = Name::from_static("container");

/// The NVIDIA Container Toolkit's hook, where its packages install it.
const DEFAULT_HOOK: AbsolutePath =
    AbsolutePath::from_static("/usr/bin/nvidia-container-runtime-hook");

/// The directories that hold Pumpkin's own files, or the kernel's, in every sandbox: no mount of
/// the operator's covers them, or goes below them.
const RESERVED: [&str; 5] = ["/pumpkin", "/.pumpkin", "/proc", "/sys", "/dev"];

/// A provider's settings, as its table holds them.
///
/// For example, `{ gpus = { model = "NVIDIA H200 NVL", devices = ["0", "1"] }, roles = { agent =
/// { network = "/run/netns/agent" } } }`. An empty table gives what a provider without settings
/// gives.
// Without `deny_unknown_fields`: the configuration names each key that no table takes.
#[derive(Debug, Default, Deserialize)]
#[serde(try_from = "SettingsTable")]
pub struct Settings {
    gpus: Option<Gpus>,
    roles: BTreeMap<Name, RoleSettings>,
}

#[derive(Deserialize)]
#[serde(expecting = "a table of the provider's settings, which may be empty")]
struct SettingsTable {
    gpus: Option<Gpus>,
    #[serde(default)]
    roles: BTreeMap<Name, RoleSettings>,
}

/// The GPUs that a provider may hand out: each sandbox of a role that needs GPUs holds as many of
/// them as it needs, which no other sandbox holds while it runs.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "GpusTable")]
pub struct Gpus {
    model: GpuModel,
    devices: Vec<Device>,
    hook: AbsolutePath,
}

#[derive(Deserialize)]
struct GpusTable {
    model: GpuModel,
    devices: Vec<Device>,
    hook: Option<AbsolutePath>,
}

/// A GPU, by its index or UUID as `nvidia-smi` lists it, such as `0` or
/// `GPU-8b6f…`: 1 to 128 ASCII letters, digits, `-`, `_`, `:`, `.` and `/`.
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    serde::Serialize
)]
#[serde(try_from = "String", into = "String")]
pub struct Device(String);

/// What a role's sandboxes get of the host beside what every sandbox gets.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(try_from = "RoleTable")]
pub struct RoleSettings {
    network: Option<AbsolutePath>,
    mounts: Vec<Mount>,
    shm_bytes: Option<NonZeroU64>,
}

#[derive(Deserialize)]
struct RoleTable {
    network: Option<AbsolutePath>,
    #[serde(default)]
    mounts: Vec<Mount>,
    shm_bytes: Option<NonZeroU64>,
}

/// A host path that a role's sandboxes hold at `destination`, read-only unless `read_only` is
/// false.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "MountTable")]
pub struct Mount {
    pub source: AbsolutePath,
    pub destination: AbsolutePath,
    pub read_only: bool,
}

#[derive(Deserialize)]
struct MountTable {
    source: AbsolutePath,
    destination: AbsolutePath,
    #[serde(default = "read_only")]
    read_only: bool,
}

const fn read_only() -> bool {
    true
}

impl TryFrom<String> for Device {
    type Error = String;

    fn try_from(device: String) -> Result<Self, Self::Error> {
        let allowed =
            |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | '/');
        if (1..=128).contains(&device.len()) && device.chars().all(allowed) {
            Ok(Self(device))
        } else {
            Err(format!(
                "`{}` is no GPU device: name one by its index or UUID, as `nvidia-smi --list-gpus` \
                 lists it, such as `0`",
                device.escape_debug()
            ))
        }
    }
}

impl From<Device> for String {
    fn from(device: Device) -> Self {
        device.0
    }
}

impl Device {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<GpusTable> for Gpus {
    type Error = String;

    fn try_from(table: GpusTable) -> Result<Self, Self::Error> {
        let GpusTable {
            model,
            devices,
            hook,
        } = table;
        if devices.is_empty() {
            return Err(
                "`gpus` lists no `devices`: list the GPUs that the provider may hand out, such as \
                 `[\"0\", \"1\"]`, or remove `gpus`"
                    .to_owned(),
            );
        }
        let mut seen = BTreeSet::new();
        if let Some(twice) = devices.iter().find(|device| !seen.insert(*device)) {
            return Err(format!(
                "`gpus` lists the device `{}` twice: list each once",
                twice.as_str()
            ));
        }
        Ok(Self {
            model,
            devices,
            hook: hook.unwrap_or(DEFAULT_HOOK),
        })
    }
}

impl Gpus {
    /// The devices, in the order that the settings list them.
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// The NVIDIA Container Toolkit's legacy hook, which gives a sandbox its GPUs.
    pub fn hook(&self) -> &AbsolutePath {
        &self.hook
    }
}

impl TryFrom<MountTable> for Mount {
    type Error = String;

    fn try_from(table: MountTable) -> Result<Self, Self::Error> {
        let MountTable {
            source,
            destination,
            read_only,
        } = table;
        if destination == AbsolutePath::root() {
            return Err("a mount's `destination` is `/`: name a directory below it".to_owned());
        }
        if let Some(reserved) = RESERVED
            .iter()
            .find(|reserved| holds(reserved, destination.as_str()))
        {
            return Err(format!(
                "a mount's `destination`, `{destination}`, is at or below `{reserved}`, which every \
                 sandbox holds for Pumpkin or the kernel: name a path outside `/pumpkin`, \
                 `/.pumpkin`, `/proc`, `/sys` and `/dev`"
            ));
        }
        Ok(Self {
            source,
            destination,
            read_only,
        })
    }
}

impl TryFrom<RoleTable> for RoleSettings {
    type Error = String;

    fn try_from(table: RoleTable) -> Result<Self, Self::Error> {
        let RoleTable {
            network,
            mounts,
            shm_bytes,
        } = table;
        let mut seen = BTreeSet::new();
        if let Some(twice) = mounts.iter().find(|mount| !seen.insert(&mount.destination)) {
            return Err(format!(
                "two mounts have the `destination` `{}`: give each its own",
                twice.destination
            ));
        }
        Ok(Self {
            network,
            mounts,
            shm_bytes,
        })
    }
}

impl TryFrom<SettingsTable> for Settings {
    type Error = String;

    fn try_from(table: SettingsTable) -> Result<Self, Self::Error> {
        let SettingsTable { gpus, roles } = table;
        let mut joined: BTreeMap<&AbsolutePath, &Name> = BTreeMap::new();
        for (role, settings) in &roles {
            let Some(network) = &settings.network else {
                continue;
            };
            if let Some(other) = joined.insert(network, role) {
                return Err(format!(
                    "roles `{other}` and `{role}` both join the network namespace `{network}`, \
                     where their sandboxes would share one loopback and `sandboxd`'s model port on \
                     it: give each role a namespace of its own"
                ));
            }
        }
        Ok(Self { gpus, roles })
    }
}

impl RoleSettings {
    /// The network namespace that the role's sandboxes join, if not one of their own.
    pub fn network(&self) -> Option<&AbsolutePath> {
        self.network.as_ref()
    }

    /// The host paths that the role's sandboxes hold, in the order that the settings list them.
    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// The size of the role's sandboxes' `/dev/shm`, if not the default.
    pub fn shm_bytes(&self) -> Option<NonZeroU64> {
        self.shm_bytes
    }
}

impl Settings {
    /// The GPUs that the provider may hand out, if any.
    pub fn gpus(&self) -> Option<&Gpus> {
        self.gpus.as_ref()
    }

    /// What `role`'s sandboxes get of the host, beside what every sandbox gets.
    pub fn role(&self, role: &Name) -> Option<&RoleSettings> {
        self.roles.get(role)
    }

    /// The classes of sandbox that the provider offers, each with its GPUs, if any: [`CLASS`],
    /// without one, and with `gpus`, `container-gpu-<n>` with `n` of them, for each `n` up to
    /// the number of devices. Placement matches a role's GPUs to a class's exactly.
    pub fn classes(&self) -> Vec<(Name, Option<Gpu>)> {
        let mut classes = vec![(CLASS, None)];
        let Some(gpus) = &self.gpus else {
            return classes;
        };
        let count = u32::try_from(gpus.devices.len()).unwrap_or(u32::MAX);
        for n in (1..=count).filter_map(NonZeroU32::new) {
            let name = Name::try_from(format!("{CLASS}-gpu-{n}"))
                .unwrap_or_else(|_| unreachable!("`container-gpu-` and digits make a name"));
            let gpu = Gpu {
                count: n,
                model: gpus.model.clone(),
            };
            classes.push((name, Some(gpu)));
        }
        classes
    }

    /// Fails, naming the first problem, if the settings name a role that `workflow` lacks, if a
    /// role's mount would cover one of its assets or lie below one, if a role that joins a network
    /// namespace may run more than one sandbox at once, which would share the namespace's
    /// loopback, or if the roles that run at once need more GPUs than the settings list.
    /// `provider` names the provider, which the problem names.
    pub fn check(&self, provider: &Name, workflow: &Workflow) -> Result<(), String> {
        let table = |role: &Name| format!("`[providers.{provider}.containerd.roles.{role}]`");
        for (role, settings) in &self.roles {
            let Some((id, sandbox)) = workflow.roles().find(|(_, sandbox)| sandbox.name == *role)
            else {
                let names: Vec<String> = (workflow.roles())
                    .map(|(_, sandbox)| format!("`{}`", sandbox.name))
                    .collect();
                return Err(format!(
                    "{} names role `{role}`, which the workflow lacks: name one of {}, or remove \
                     the table",
                    table(role),
                    names.join(", ")
                ));
            };
            for mount in &settings.mounts {
                let destination = mount.destination.as_str();
                let covered = (sandbox.assets.iter()).find(|asset| {
                    holds(destination, asset.path.as_str())
                        || holds(asset.path.as_str(), destination)
                });
                if let Some(asset) = covered {
                    return Err(format!(
                        "{} mounts `{destination}`, which would meet the role's asset at `{}`: \
                         name a destination apart from it",
                        table(role),
                        asset.path
                    ));
                }
            }
            let instances = workflow.capacity().instances(id);
            if settings.network.is_some() && instances.get() > 1 {
                return Err(format!(
                    "{} names a `network`, but the run may run {instances} of the role's \
                     sandboxes at once, which would share the namespace's loopback and \
                     `sandboxd`'s model port on it: remove `network`, or run one at a time",
                    table(role)
                ));
            }
        }
        let devices = self.gpus.as_ref().map_or(0, |gpus| gpus.devices.len());
        for phase in workflow.capacity().phases() {
            let needs = phase.iter().filter_map(|(&role, instances)| {
                let gpu = workflow.sandbox(role).needs.gpu.as_ref()?;
                Some(u64::from(gpu.count.get()) * u64::from(instances.get()))
            });
            let needed: u64 = needs.sum();
            if needed > u64::try_from(devices).unwrap_or(u64::MAX) {
                return Err(format!(
                    "the workflow's roles need {needed} GPUs at once, and provider `{provider}` \
                     may hand out {devices}: list more in `[providers.{provider}.containerd.gpus]`, \
                     or give the roles fewer"
                ));
            }
        }
        Ok(())
    }

    /// Fails, naming the first, if the GPUs' hook, a mount's source or a role's network namespace
    /// is missing from this machine. `provider` names the provider, which the problem names.
    pub fn check_host(&self, provider: &Name) -> Result<(), String> {
        if let Some(Gpus { hook, .. }) = &self.gpus {
            fs::metadata(Path::new(hook.as_str())).map_err(|error| {
                format!(
                    "`[providers.{provider}.containerd.gpus]` names the hook `{hook}`, which can't \
                     be found on this machine ({error}): install the NVIDIA Container Toolkit, or \
                     name where its `nvidia-container-runtime-hook` is in `hook`"
                )
            })?;
        }
        let table = |role: &Name| format!("`[providers.{provider}.containerd.roles.{role}]`");
        for (role, settings) in &self.roles {
            let missing = |what: &str, path: &AbsolutePath, error: std::io::Error| {
                format!(
                    "{} names the {what} `{path}`, which can't be found on this machine \
                     ({error}): make it, or name one that exists",
                    table(role)
                )
            };
            for mount in &settings.mounts {
                let source = &mount.source;
                fs::metadata(Path::new(source.as_str()))
                    .map_err(|error| missing("mount source", source, error))?;
            }
            if let Some(network) = &settings.network {
                fs::metadata(Path::new(network.as_str()))
                    .map_err(|error| missing("network namespace", network, error))?;
            }
        }
        Ok(())
    }
}

/// Whether `path` is `dir`, a normalized absolute path, or below it.
fn holds(dir: &str, path: &str) -> bool {
    let below = path.strip_prefix(dir.trim_end_matches('/'));
    below.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Advice for giving a provider of this kind GPUs, by its name.
pub(crate) fn gpu_advice(provider: &Name) -> String {
    format!(
        "list the GPUs that provider `{provider}` may hand out in \
         `[providers.{provider}.containerd.gpus]`, as `pumpkin help config` says"
    )
}
