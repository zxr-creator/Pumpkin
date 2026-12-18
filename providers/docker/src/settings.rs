//! The settings of a provider of kind `docker`, `[providers.<name>.docker]`: the prefix of its
//! containers' names, the GPUs that it may hand out, and what each role's sandboxes get of the host
//! beside what every sandbox gets. Without them, a sandbox gets no GPU, no host directory and
//! loopback-only networking.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use containerd_provider::CLASS;
pub use containerd_provider::{Device, Mount};
use schema::ir::{Gpu, GpuModel, Name};
use schema::workflow::Workflow;
use serde::Deserialize;

/// The prefix of a provider's containers' names unless its settings name one.
const DEFAULT_PREFIX: &str = "pumpkin-";

/// A provider's settings, as its table holds them.
///
/// For example, `{ prefix = "cq-pk-", gpus = { model = "NVIDIA H200 NVL", devices = ["7"] }, roles
/// = { agent = { network = "bridge" } } }`. An empty table gives what a provider without settings
/// gives.
// Without `deny_unknown_fields`: the configuration names each key that no table takes.
#[derive(Debug, Deserialize)]
#[serde(try_from = "SettingsTable")]
pub struct Settings {
    prefix: Prefix,
    gpus: Option<Gpus>,
    roles: BTreeMap<Name, RoleSettings>,
}

#[derive(Deserialize)]
#[serde(expecting = "a table of the provider's settings, which may be empty")]
struct SettingsTable {
    prefix: Option<Prefix>,
    gpus: Option<Gpus>,
    #[serde(default)]
    roles: BTreeMap<Name, RoleSettings>,
}

/// What every container's name and image's domain starts with: 1 to 32 lowercase ASCII letters,
/// digits and `-`, starting with a letter or digit, as Docker takes the start of each.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Prefix(String);

/// The GPUs that a provider may hand out: each sandbox of a role that needs GPUs holds as many of
/// them as it needs, which no other sandbox holds while it runs.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "GpusTable")]
pub struct Gpus {
    model: GpuModel,
    devices: Vec<Device>,
}

#[derive(Deserialize)]
struct GpusTable {
    model: GpuModel,
    devices: Vec<Device>,
}

/// What a role's sandboxes get of the host beside what every sandbox gets.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(try_from = "RoleTable")]
pub struct RoleSettings {
    network: Option<Network>,
    mounts: Vec<Mount>,
    shm_bytes: Option<NonZeroU64>,
}

#[derive(Deserialize)]
struct RoleTable {
    network: Option<Network>,
    #[serde(default)]
    mounts: Vec<Mount>,
    shm_bytes: Option<NonZeroU64>,
}

/// A Docker network that a role's sandboxes join in place of one with only a loopback.
///
/// Such as `bridge`: 1 to 64 ASCII letters, digits, `_`, `.` and `-`, starting with a letter or
/// digit, and neither `host` nor `none`.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Network(String);

/// Whether `name` is 1 to `max` ASCII letters, digits, `_`, `.` and `-`, starting with a letter or
/// digit, as Docker names its objects.
fn docker_name(name: &str, max: usize) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    (1..=max).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(allowed)
}

impl TryFrom<String> for Prefix {
    type Error = String;

    fn try_from(prefix: String) -> Result<Self, Self::Error> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if docker_name(&prefix, 32) && prefix.chars().all(allowed) {
            Ok(Self(prefix))
        } else {
            Err(format!(
                "`{}` is no prefix of a container's name: use 1 to 32 lowercase ASCII letters, \
                 digits and `-`, starting with a letter or digit, such as `pumpkin-`",
                prefix.escape_debug()
            ))
        }
    }
}

impl TryFrom<String> for Network {
    type Error = String;

    fn try_from(network: String) -> Result<Self, Self::Error> {
        if matches!(network.as_str(), "host" | "none") {
            return Err(format!(
                "`network` is `{network}`: name a Docker network of its own for the role's \
                 sandboxes, such as `bridge`, or leave `network` out for loopback alone"
            ));
        }
        if docker_name(&network, 64) {
            Ok(Self(network))
        } else {
            Err(format!(
                "`{}` is no Docker network's name: use 1 to 64 ASCII letters, digits, `_`, `.` \
                 and `-`, starting with a letter or digit, such as `bridge`",
                network.escape_debug()
            ))
        }
    }
}

impl Network {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<GpusTable> for Gpus {
    type Error = String;

    fn try_from(table: GpusTable) -> Result<Self, Self::Error> {
        let GpusTable { model, devices } = table;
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
        if let Some(listed) = devices.iter().find(|device| device.as_str().contains(',')) {
            return Err(format!(
                "`gpus` lists the device `{}`, which holds `,`: name each device alone",
                listed.as_str()
            ));
        }
        Ok(Self { model, devices })
    }
}

impl Gpus {
    /// The devices, in the order that the settings list them.
    pub fn devices(&self) -> &[Device] {
        &self.devices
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
        // Docker reads a `--mount` as comma-separated fields.
        let unsplit = |path: &str| !path.contains([',', '"', '\n']);
        let split = mounts
            .iter()
            .find(|mount| !unsplit(mount.source.as_str()) || !unsplit(mount.destination.as_str()));
        if let Some(mount) = split {
            return Err(format!(
                "the mount of `{}` at `{}` names a path that holds `,`, `\"` or a newline, which \
                 Docker would split: name paths without them",
                mount.source, mount.destination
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
        let SettingsTable {
            prefix,
            gpus,
            roles,
        } = table;
        let prefix = prefix.unwrap_or_else(|| Prefix(DEFAULT_PREFIX.to_owned()));
        Ok(Self {
            prefix,
            gpus,
            roles,
        })
    }
}

impl RoleSettings {
    /// The Docker network that the role's sandboxes join, if not one with only a loopback.
    pub fn network(&self) -> Option<&Network> {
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
    /// What every container's name starts with, and the domain that names its images.
    pub fn prefix(&self) -> &str {
        &self.prefix.0
    }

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
    /// role's mount would cover one of its assets or lie below one, or if the roles that run at
    /// once need more GPUs than the settings list. `provider` names the provider, which the
    /// problem names.
    pub fn check(&self, provider: &Name, workflow: &Workflow) -> Result<(), String> {
        let table = |role: &Name| format!("`[providers.{provider}.docker.roles.{role}]`");
        for (role, settings) in &self.roles {
            let Some((_, sandbox)) = workflow.roles().find(|(_, sandbox)| sandbox.name == *role)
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
                     may hand out {devices}: list more in `[providers.{provider}.docker.gpus]`, \
                     or give the roles fewer"
                ));
            }
        }
        Ok(())
    }

    /// Fails, naming the first, if a mount's source is missing from this machine. `provider`
    /// names the provider, which the problem names.
    pub fn check_host(&self, provider: &Name) -> Result<(), String> {
        for (role, settings) in &self.roles {
            for mount in &settings.mounts {
                let source = &mount.source;
                fs::metadata(Path::new(source.as_str())).map_err(|error| {
                    format!(
                        "`[providers.{provider}.docker.roles.{role}]` names the mount source \
                         `{source}`, which can't be found on this machine ({error}): make it, or \
                         name one that exists"
                    )
                })?;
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
         `[providers.{provider}.docker.gpus]`, as `pumpkin help config` says"
    )
}
