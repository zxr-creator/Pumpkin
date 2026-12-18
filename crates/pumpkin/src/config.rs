//! Machine configuration (`pumpkin.toml`): [`Config`] for direct runs or [`Client`] for a
//! controller (`[controllers.<name>]`). Refuses unknown keys and files mixing both forms; see
//! `pumpkin help config` for the schema.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

mod docker_host;
mod unknown;

use carrier::attested::GatewayAddress;
use engine::{BuildKitConfig, RegistryConfig};
use route::{Headers, Key, Serving, UpstreamUrl};
use runtime::{Budgets, TokenPrices};
use schema::ir::{Api, ApiRoute, ModelName, ModelRoute, Name};
use schema::workflow::{ByRole, Workflow};
use serde::{Deserialize, Deserializer, Serialize, de};
use stdx::Context;
pub(crate) use unknown::remove_unknown;
use unknown::{known, tables};

pub(crate) enum Execution {
    Local {
        buildkit: BuildKitConfig,
        containerd: ContainerdConfig,
        provider: Name,
        settings: containerd_provider::Settings,
    },
    Remote {
        buildkit: BuildKitConfig,
        providers: Providers<RemoteKind>,
    },
    /// On the local Docker daemon, which builds the images with its own BuildKit.
    Docker {
        provider: Name,
        settings: docker::Settings,
    },
}

pub(crate) struct Config {
    pub(crate) execution: Execution,
    pub(crate) gateway: Gateway,
    pub(crate) upstreams: Upstreams,
}

/// Selected controller configuration and upstreams sent with each job.
pub(crate) struct Client {
    pub(crate) controller: Controller,
    pub(crate) upstreams: Upstreams,
    pub(crate) path: PathBuf,
}

enum Target {
    Machine(Box<Config>),
    Controllers(Controllers),
}

struct Controllers {
    by_name: BTreeMap<crate::controller::Name, Controller>,
    upstreams: Upstreams,
    path: PathBuf,
}

// Omit `deny_unknown_fields` on controller-setting tables so jobs can ignore newer envelope keys
// via `remove_unknown`; machine configs still reject unknown keys in `target`.
#[derive(Deserialize)]
struct Tables {
    containerd: Option<ContainerdConfig>,
    buildkit: Option<BuildKitConfig>,
    registries: Option<BTreeMap<Name, RegistryConfig>>,
    providers: Option<BTreeMap<Name, RawKind>>,
    gateway: Option<Gateway>,
    #[serde(default)]
    upstreams: Upstreams,
    controllers: Option<BTreeMap<crate::controller::Name, ControllerTable>>,
}

pub(crate) struct Controller {
    pub(crate) name: crate::controller::Name,
    pub(crate) find: Find,
    pub(crate) modal: Option<ClientModal>,
}

#[derive(Clone)]
pub(crate) enum Find {
    Ec2 {
        region: aws::Region,
        interface: Interface,
    },
    Address(crate::controller::Address),
}

/// Which address of an EC2 controller (`ssh_interface`) the client dials.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Interface {
    #[default]
    PrivateIp,
    PublicIp,
}

impl Interface {
    pub(crate) fn address(self) -> &'static str {
        match self {
            Self::PrivateIp => "private address",
            Self::PublicIp => "public address",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControllerTable {
    region: Option<aws::Region>,
    address: Option<crate::controller::Address>,
    ssh_interface: Option<Interface>,
    modal: Option<ClientModal>,
}

impl Controller {
    fn of(name: crate::controller::Name, table: ControllerTable) -> Result<Self, String> {
        let ControllerTable {
            region,
            address,
            ssh_interface,
            modal,
        } = table;
        let find = match (region, address, ssh_interface) {
            (Some(region), None, interface) => Find::Ec2 {
                region,
                interface: interface.unwrap_or_default(),
            },
            (None, Some(address), None) => Find::Address(address),
            (None, Some(_), Some(_)) => {
                return Err(format!(
                    "`[controllers.{name}]` names `ssh_interface` beside `address`, but only a \
                     controller that deploy/aws made has addresses to choose from: remove \
                     `ssh_interface`"
                ));
            }
            (Some(_), Some(_), _) | (None, None, _) => {
                return Err(format!(
                    "`[controllers.{name}]` names both or neither of `region` and `address`: name \
                     the `region` of a controller that deploy/aws made, or the `address` of one \
                     elsewhere"
                ));
            }
        };
        // Modal sandboxes need the EC2 instance's public IP from IMDS.
        if let (Find::Address(_), Some(_)) = (&find, &modal) {
            return Err(format!(
                "`[controllers.{name}]` names `modal` beside `address`, but a Modal provider needs \
                 a controller that deploy/aws made: remove `[controllers.{name}.modal]`"
            ));
        }
        Ok(Self { name, find, modal })
    }
}

/// Client-side Modal config completed on the controller with `images` and `dials_from`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientModal {
    profile: String,
    classes: BTreeMap<Name, modal::SandboxClass>,
}

/// Client configuration subset sent with each controller job.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sent {
    pub(crate) controller: crate::controller::Name,
    #[serde(default)]
    pub(crate) upstreams: Upstreams,
    pub(crate) modal: Option<SentModal>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SentModal {
    profile: String,
    classes: BTreeMap<Name, modal::SandboxClass>,
}

// Without `deny_unknown_fields`, as `Tables`.
#[derive(Deserialize)]
pub(crate) struct ContainerdConfig {
    #[serde(default = "default_containerd_socket")]
    pub(crate) socket: PathBuf,
    #[serde(default = "default_containerd_namespace")]
    pub(crate) namespace: String,
}

fn default_containerd_socket() -> PathBuf {
    PathBuf::from(containerd::DEFAULT_SOCKET)
}

fn default_containerd_namespace() -> String {
    containerd::DEFAULT_NAMESPACE.to_owned()
}

impl ContainerdConfig {
    fn validate(&self) -> Result<(), String> {
        if !self.socket.is_absolute() {
            return Err(format!(
                "`[containerd] socket` is `{}`: give an absolute path, such as `{}`",
                self.socket.display(),
                containerd::DEFAULT_SOCKET
            ));
        }
        containerd::validate_namespace(&self.namespace)
            .map_err(|error| format!("`[containerd] namespace`: {error}"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawKind {
    Containerd(containerd_provider::Settings),
    Docker(docker::Settings),
    Ec2(ec2::Settings),
    Modal(modal::Settings),
}

pub(crate) enum RemoteKind {
    Ec2 {
        settings: ec2::Settings,
        registry: RegistryConfig,
    },
    Modal {
        settings: modal::Settings,
        registry: RegistryConfig,
    },
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Gateway {
    #[serde(default, deserialize_with = "address")]
    pub(crate) private: Option<GatewayAddress>,
}

pub(crate) struct Providers<T>(BTreeMap<Name, T>);

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Upstreams(BTreeMap<Name, Upstream>);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    #[serde(deserialize_with = "base")]
    url: String,
    // Key stays in a separate file so configs contain no secrets.
    key_file: PathBuf,
    // Left out of a job when it is `key`, so that a controller that predates it takes the job.
    #[serde(default, skip_serializing_if = "Auth::is_key")]
    auth: Auth,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_read_timeout_seconds: Option<route::ReadIdle>,
    models: Vec<Model>,
}

/// How an upstream takes its key: `key`, an API key, or `oauth`, an OAuth access token of the
/// Messages API's ([`route::Auth`]).
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Auth {
    #[default]
    Key,
    #[serde(rename = "oauth")]
    OAuth,
}

impl Auth {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "`skip_serializing_if` passes the field by reference"
    )]
    fn is_key(&self) -> bool {
        *self == Self::Key
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Model {
    name: ModelName,
    upstream_name: ModelName,
    #[serde(skip_serializing_if = "Option::is_none")]
    usd_per_mtok: Option<TokenPrices>,
}

impl Execution {
    fn local(
        buildkit: BuildKitConfig,
        containerd: ContainerdConfig,
        raw: BTreeMap<Name, RawKind>,
        has_registries: bool,
    ) -> Result<Self, String> {
        containerd.validate()?;
        let mut local_names: Vec<(Name, containerd_provider::Settings)> = Vec::new();
        let mut remote_names: Vec<(Name, &'static str)> = Vec::new();
        for (name, kind) in raw {
            match kind {
                RawKind::Containerd(settings) => local_names.push((name, settings)),
                RawKind::Docker(_) => remote_names.push((name, "docker")),
                RawKind::Ec2(_) => remote_names.push((name, "ec2")),
                RawKind::Modal(_) => remote_names.push((name, "modal")),
            }
        }
        let names: Vec<Name> = local_names.iter().map(|(name, _)| name.clone()).collect();
        check_local_providers(&names, &remote_names)?;
        if has_registries {
            return Err(
                "`[registries]` can't be used with `[containerd]`: remove `[registries]`, or \
                 remove `[containerd]` for remote providers (`ec2` and `modal`)"
                    .to_owned(),
            );
        }
        let Some((provider, settings)) = local_names.into_iter().next() else {
            return Err(
                "`[providers]` names no provider: name one in `[providers.<name>.containerd]`"
                    .to_owned(),
            );
        };
        Ok(Self::Local {
            buildkit,
            containerd,
            provider,
            settings,
        })
    }

    fn remote(
        buildkit: BuildKitConfig,
        raw: BTreeMap<Name, RawKind>,
        registries: &BTreeMap<Name, RegistryConfig>,
    ) -> Result<Self, String> {
        enum RemoteRaw {
            Ec2(ec2::Settings),
            Modal(modal::Settings),
        }
        let mut local_quoted = Vec::new();
        let mut remote_raw = Vec::new();
        for (name, kind) in raw {
            match kind {
                RawKind::Containerd(_) => local_quoted.push(format!("`{name}`")),
                RawKind::Docker(_) => {
                    return Err(format!(
                        "provider `{name}` is of kind `docker`, which builds with Docker's own \
                         BuildKit and stands alone: keep `[providers.{name}.docker]` alone, \
                         without `[buildkit]` or `[registries]`"
                    ));
                }
                RawKind::Ec2(settings) => remote_raw.push((name, RemoteRaw::Ec2(settings))),
                RawKind::Modal(settings) => remote_raw.push((name, RemoteRaw::Modal(settings))),
            }
        }
        match local_quoted.as_slice() {
            [] => {}
            [local] => {
                return Err(format!(
                    "provider {local} is of kind `containerd`, which needs `[containerd]`: add \
                     `[containerd]` for local containerd sandboxes, or remove {local}"
                ));
            }
            [others @ .., last] => {
                return Err(format!(
                    "providers {} and {last} are of kind `containerd`, which needs \
                     `[containerd]`: add `[containerd]` for local containerd sandboxes, or remove \
                     them",
                    others.join(", ")
                ));
            }
        }
        if remote_raw.is_empty() {
            return Err(
                "`[providers]` names no provider: name one of kind `ec2` or `modal` in \
                 `[providers.<name>.<kind>]`"
                    .to_owned(),
            );
        }
        let mut remote_providers = BTreeMap::new();
        let mut used_registries = BTreeSet::new();
        for (name, kind) in remote_raw {
            match kind {
                RemoteRaw::Ec2(settings) => {
                    let registry_name = &settings.images().registry;
                    let registry = resolve_registry(&name, registry_name, registries)?;
                    used_registries.insert(registry_name.clone());
                    remote_providers.insert(name, RemoteKind::Ec2 { settings, registry });
                }
                RemoteRaw::Modal(settings) => {
                    let registry_name = &settings.images().registry;
                    let registry = resolve_registry(&name, registry_name, registries)?;
                    used_registries.insert(registry_name.clone());
                    remote_providers.insert(name, RemoteKind::Modal { settings, registry });
                }
            }
        }
        check_unused_registries(registries, &used_registries)?;
        Ok(Self::Remote {
            buildkit,
            providers: Providers(remote_providers),
        })
    }
}

fn check_local_providers(
    local_names: &[Name],
    remote_names: &[(Name, &'static str)],
) -> Result<(), String> {
    let local_quoted: Vec<String> = local_names.iter().map(|n| format!("`{n}`")).collect();
    // Multiple local providers would share one daemon and collide during sweeps.
    if let Some((last, others)) = local_quoted.split_last()
        && !others.is_empty()
    {
        return Err(format!(
            "providers {} and {last} are each of kind `containerd`, so each would be the \
             machine's one containerd daemon, `[containerd]`'s: keep one of them",
            others.join(", ")
        ));
    }
    let remote_quoted: Vec<String> = remote_names
        .iter()
        .map(|(name, _)| format!("`{name}`"))
        .collect();
    if let [local] = local_quoted.as_slice()
        && !remote_quoted.is_empty()
    {
        return Err(format!(
            "provider {local} is of kind `containerd`, beside {}: a machine runs its roles either \
             locally with `[containerd]` or on remote providers (`ec2` and `modal`) without it, \
             so keep {local} alone, or remove it and `[containerd]`",
            remote_quoted.join(" and ")
        ));
    }
    match remote_names {
        [] => Ok(()),
        [(name, kind)] => Err(format!(
            "provider `{name}` is of kind `{kind}`, which can't be used with `[containerd]`: \
             remove `[containerd]` for remote providers (`ec2` and `modal`), or use a \
             `containerd` provider"
        )),
        _ => match remote_quoted.as_slice() {
            [others @ .., last] => Err(format!(
                "providers {} and {last} are remote providers (`ec2` and `modal`), which can't \
                 be used with `[containerd]`: remove `[containerd]` for remote providers, or use \
                 a `containerd` provider",
                others.join(", ")
            )),
            [] => Ok(()),
        },
    }
}

fn check_unused_registries(
    registries: &BTreeMap<Name, RegistryConfig>,
    used: &BTreeSet<Name>,
) -> Result<(), String> {
    let unused: Vec<String> = registries
        .keys()
        .filter(|name| !used.contains(*name))
        .map(|name| format!("`[registries.{name}]`"))
        .collect();
    if unused.is_empty() {
        return Ok(());
    }
    let (is, it) = if unused.len() == 1 {
        ("is", "it")
    } else {
        ("are", "them")
    };
    Err(format!(
        "{} {is} unused: reference {it} from a provider's `images.registry` or remove {it}",
        unused.join(", ")
    ))
}

impl<T> Providers<T> {
    pub(crate) fn by_name(&self) -> &BTreeMap<Name, T> {
        &self.0
    }

    pub(crate) fn get(&self, name: &Name) -> Option<&T> {
        self.0.get(name)
    }
}

pub(crate) struct Models {
    pub(crate) servings: ByRole<Vec<Serving>>,
    pub(crate) budgets: Budgets,
    pub(crate) prices: BTreeMap<ModelName, TokenPrices>,
}

impl Upstreams {
    /// Resolves every model route and budget in `workflow` against these upstreams.
    pub(crate) fn models(&self, workflow: &Workflow) -> Result<Models, String> {
        let servings = workflow.by_role(|(role, _)| match workflow.model(role) {
            Some(route) => self.serving(route),
            None => Ok(Vec::new()),
        })?;
        let prices = self.prices();
        let budgets = runtime::budgets(workflow, &prices)?;
        Ok(Models {
            servings,
            budgets,
            prices,
        })
    }

    fn serving(&self, route: &ModelRoute) -> Result<Vec<Serving>, String> {
        route
            .as_slice()
            .iter()
            .map(|entry| self.serves(entry))
            .collect()
    }

    fn prices(&self) -> BTreeMap<ModelName, TokenPrices> {
        let models = self.0.values().flat_map(|upstream| &upstream.models);
        let priced = models.filter_map(|model| Some((model.name.clone(), model.usd_per_mtok?)));
        priced.collect()
    }

    pub(crate) fn key_files(&self) -> impl ExactSizeIterator<Item = String> {
        self.0.keys().map(key_file)
    }

    /// Rewrites each upstream's `key_file` to point inside `dir`.
    pub(crate) fn keys_in(&mut self, dir: &Path) {
        for (name, upstream) in &mut self.0 {
            upstream.key_file = dir.join(key_file(name));
        }
    }

    fn serves(&self, entry: &ApiRoute) -> Result<Serving, String> {
        let ApiRoute {
            api,
            models,
            request_headers,
            response_headers,
            budget: _,
        } = entry;
        let serves = |upstream: &Upstream| {
            let served =
                |model: &ModelName| upstream.models.iter().any(|served| served.name == *model);
            models.as_slice().iter().all(served)
        };
        let fix = if self.0.is_empty() {
            "add an `[upstreams.<name>]` that lists them"
        } else {
            "list them all under one"
        };
        // At most one does: each model is listed once, and an entry allows one at least.
        let Some((name, upstream)) = self.0.iter().find(|(_, upstream)| serves(upstream)) else {
            let named: Vec<String> = models
                .as_slice()
                .iter()
                .map(|model| format!("`{model}`"))
                .collect();
            return Err(format!(
                "no upstream serves every model that the workflow's route allows, {}: {fix}",
                named.join(", ")
            ));
        };
        let Upstream {
            url,
            key_file,
            auth,
            idle_read_timeout_seconds,
            models,
        } = upstream;
        let auth = match (auth, api) {
            (Auth::Key, _) => route::Auth::Key,
            (Auth::OAuth, Api::Messages) => route::Auth::OAuth,
            (Auth::OAuth, Api::Responses | Api::Chat | Api::GenerateContent) => {
                return Err(format!(
                    "the upstream `{name}` takes an OAuth token (`auth = \"oauth\"`), which only \
                     the Messages API takes, but the workflow's route reaches it through the \
                     `{api}` API: route its models through `messages`, or give it an API key"
                ));
            }
        };
        let models = models
            .iter()
            .map(|model| (model.name.clone(), model.upstream_name.clone()));
        Ok(Serving {
            name: name.clone(),
            api: *api,
            url: UpstreamUrl::try_from(endpoint(url, *api))?,
            key: Key::read(key_file)?,
            auth,
            read_idle: idle_read_timeout_seconds.unwrap_or_default(),
            models: models.collect(),
            headers: Headers {
                request: request_headers.clone(),
                response: response_headers.clone(),
            },
        })
    }
}

fn base<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let url = String::deserialize(deserializer)?;
    // Do not echo the URL since it may contain credentials.
    if url.contains(['?', '#']) {
        return Err(de::Error::custom(
            "the upstream's URL has a query or a fragment: name the API's base URL alone, below \
             which the route reaches each API's endpoint",
        ));
    }
    let base = url.strip_suffix('/').unwrap_or(&url).to_owned();
    UpstreamUrl::try_from(base.clone()).map_err(de::Error::custom)?;
    Ok(base)
}

fn endpoint(base: &str, api: Api) -> String {
    let path = match api {
        Api::Responses => "/responses",
        Api::Chat => "/chat/completions",
        Api::Messages => "/messages",
        Api::GenerateContent => "/models",
    };
    format!("{base}{path}")
}

fn address<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<GatewayAddress>, D::Error> {
    let address = String::deserialize(deserializer)?;
    let parsed: SocketAddr = address.parse().map_err(|_| {
        de::Error::custom(format!(
            "`{}` is not an IP address and a port: name one such as `172.31.0.10:7433`",
            address.escape_debug()
        ))
    })?;
    GatewayAddress::try_from(parsed)
        .map(Some)
        .map_err(de::Error::custom)
}

pub(crate) fn read(path: &Path) -> Result<Config, String> {
    parse(path, &text(path)?)
}

fn text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| {
        format!(
            "the configuration {} can't be read ({error}): write one there, as \
             `pumpkin help config` says, or name another file with `--config`",
            path.display()
        )
    })
}

pub(crate) struct ForCheck {
    pub(crate) upstreams: Upstreams,
    /// Only a machine configuration has these settings. A controller assembles them for each job.
    pub(crate) local: Option<(Execution, Gateway)>,
}

pub(crate) fn for_check(path: &Path) -> Result<ForCheck, String> {
    Ok(match target(path, &text(path)?)? {
        Target::Machine(config) => {
            let Config {
                execution,
                gateway,
                upstreams,
            } = *config;
            ForCheck {
                upstreams,
                local: Some((execution, gateway)),
            }
        }
        Target::Controllers(Controllers { upstreams, .. }) => ForCheck {
            upstreams,
            local: None,
        },
    })
}

pub(crate) fn parse(path: &Path, text: &str) -> Result<Config, String> {
    match target(path, text)? {
        Target::Machine(config) => Ok(*config),
        Target::Controllers(_) => Err(format!(
            "{}: it names `[controllers]`, and so no local providers of this machine's: name a \
             configuration with `[buildkit]` with `--config`",
            path.display()
        )),
    }
}

/// Loads the selected controller from `config` (or the default path), returning `None` for a
/// machine config when `controller` is omitted.
pub(crate) fn client(
    config: Option<&str>,
    controller: Option<&crate::controller::Name>,
) -> Result<Option<Client>, String> {
    let path = match (config, controller) {
        (Some(config), _) => PathBuf::from(config),
        (None, Some(_)) => crate::default_config()?,
        (None, None) => match crate::default_config() {
            Ok(path) => path,
            Err(_) => return Ok(None),
        },
    };
    let text = match (fs::read_to_string(&path), controller) {
        (Ok(text), _) => text,
        (Err(error), Some(name)) => {
            return Err(format!(
                "the configuration {} can't be read ({error}): write one there that names \
                 `[controllers.{name}]`, as `pumpkin help config` says",
                path.display()
            ));
        }
        // Leave missing-file reporting to the caller that reads the machine config.
        (Err(_), None) => return Ok(None),
    };
    let target = match target(&path, &text) {
        Ok(target) => target,
        Err(error) => {
            let raw = toml::from_str::<toml::Table>(&text);
            let named = |raw: &toml::Table| {
                ["controllers", "controller"]
                    .iter()
                    .any(|key| raw.contains_key(*key))
            };
            if controller.is_some() || raw.is_ok_and(|raw| named(&raw)) {
                return Err(error);
            }
            return Ok(None);
        }
    };
    match (target, controller) {
        (Target::Controllers(controllers), named) => chosen(controllers, named).map(Some),
        (Target::Machine(_), None) => Ok(None),
        (Target::Machine(_), Some(name)) => Err(format!(
            "{}: it names no `[controllers]`, so no controller `{name}`, as its runs go to its own \
             providers: leave out `--controller`, or name `[controllers.{name}]` there",
            path.display()
        )),
    }
}

fn chosen(
    controllers: Controllers,
    name: Option<&crate::controller::Name>,
) -> Result<Client, String> {
    let Controllers {
        mut by_name,
        upstreams,
        path,
    } = controllers;
    let names: Vec<String> = by_name.keys().map(|name| format!("`{name}`")).collect();
    let picked = match name {
        Some(name) => by_name.remove(name),
        None if by_name.len() == 1 => by_name.into_values().next(),
        None => None,
    };
    let Some(controller) = picked else {
        return Err(match name {
            Some(name) => format!(
                "{}: it names no controller `{name}`: name one of {} with `--controller`",
                path.display(),
                names.join(", ")
            ),
            None => format!(
                "{}: it names several controllers, {}: name one with `--controller`",
                path.display(),
                names.join(", ")
            ),
        });
    };
    Ok(Client {
        controller,
        upstreams,
        path,
    })
}

fn target(path: &Path, text: &str) -> Result<Target, String> {
    // `toml` ends its message, which quotes the line, with a newline of its own.
    let shown = |error: toml::de::Error| error.to_string().trim_end().to_owned();
    let parsed = toml::Deserializer::parse(text).and_then(tables);
    let (
        Tables {
            containerd,
            buildkit,
            registries,
            providers,
            gateway,
            mut upstreams,
            controllers,
        },
        unknown,
    ) = parsed.map_err(shown).context(path.display())?;
    known(path, text, &unknown)?;
    unique(&upstreams).context(path.display())?;
    // Resolve relative `key_file` paths against the config file's directory.
    let dir = path.parent().unwrap_or(Path::new(""));
    for upstream in upstreams.0.values_mut() {
        upstream.key_file = dir.join(&upstream.key_file);
    }
    if let Some(controllers) = controllers {
        return controllers_target(
            path,
            controllers,
            upstreams,
            &[
                ("`[containerd]`", containerd.is_some()),
                ("`[buildkit]`", buildkit.is_some()),
                ("`[registries]`", registries.is_some()),
                ("`[providers]`", providers.is_some()),
                ("`[gateway]`", gateway.is_some()),
            ],
        );
    }
    let execution = execution_of(path, containerd, buildkit, registries, providers)?;
    Ok(Target::Machine(Box::new(Config {
        execution,
        gateway: gateway.unwrap_or_default(),
        upstreams,
    })))
}

fn execution_of(
    path: &Path,
    containerd: Option<ContainerdConfig>,
    buildkit: Option<BuildKitConfig>,
    registries: Option<BTreeMap<Name, RegistryConfig>>,
    providers: Option<BTreeMap<Name, RawKind>>,
) -> Result<Execution, String> {
    let missing_providers = || {
        format!(
            "{}: `[providers.<name>.<kind>]` is missing: name it, or `[controllers.<name>]`, as \
             `pumpkin help config` says",
            path.display()
        )
    };
    let mut providers = providers;
    if let Some(raw) = providers.take_if(|raw| docker_host::named(raw)) {
        let beside = [
            ("`[buildkit]`", buildkit.is_some()),
            ("`[containerd]`", containerd.is_some()),
            ("`[registries]`", registries.is_some()),
        ];
        return docker_host::execution(raw, &beside).context(path.display());
    }
    let Some(buildkit) = buildkit else {
        if containerd.is_some() {
            return Err(format!(
                "{}: `[containerd]` requires `[buildkit]`: add `[buildkit]` with `host = \
                 \"unix:///run/buildkit/buildkitd.sock\"`, as `pumpkin help config` says",
                path.display()
            ));
        }
        return Err(format!(
            "{}: `[buildkit]` is missing: name `[buildkit]` or `[controllers.<name>]`, as \
             `pumpkin help config` says",
            path.display()
        ));
    };
    let providers = providers.ok_or_else(missing_providers)?;
    if let Some(containerd) = containerd {
        Execution::local(buildkit, containerd, providers, registries.is_some())
            .context(path.display())
    } else {
        let registries = registries.unwrap_or_default();
        Execution::remote(buildkit, providers, &registries).context(path.display())
    }
}

fn controllers_target(
    path: &Path,
    controllers: BTreeMap<crate::controller::Name, ControllerTable>,
    upstreams: Upstreams,
    machine_tables: &[(&str, bool)],
) -> Result<Target, String> {
    let beside: Vec<&str> = machine_tables
        .iter()
        .filter_map(|(table, given)| given.then_some(*table))
        .collect();
    if !beside.is_empty() {
        return Err(format!(
            "{}: it names `[controllers]` beside {}: a machine's runs go either to its \
             controllers or to its own providers, so keep `[controllers]`, beside `[upstreams]`, \
             or remove it",
            path.display(),
            beside.join(" and ")
        ));
    }
    if controllers.is_empty() {
        return Err(format!(
            "{}: `[controllers]` names no controller: name each in `[controllers.<name>]`, as \
             `pumpkin help config` says",
            path.display()
        ));
    }
    let controllers = (controllers.into_iter())
        .map(|(name, table)| Ok((name.clone(), Controller::of(name, table)?)))
        .collect::<Result<_, String>>()
        .context(path.display())?;
    Ok(Target::Controllers(Controllers {
        by_name: controllers,
        upstreams,
        path: path.to_owned(),
    }))
}

fn resolve_registry(
    provider: &Name,
    registry: &Name,
    registries: &BTreeMap<Name, RegistryConfig>,
) -> Result<RegistryConfig, String> {
    registries.get(registry).cloned().ok_or_else(|| {
        format!(
            "provider `{provider}` names registry `{registry}`, which `[registries]` doesn't \
             declare: add `[registries.{registry}]`"
        )
    })
}

impl Client {
    /// Returns the job payload and source key paths in upstream order.
    pub(crate) fn sent(&self) -> (Sent, Vec<PathBuf>) {
        let mut upstreams = self.upstreams.clone();
        let mut keys = Vec::new();
        for (name, upstream) in &mut upstreams.0 {
            keys.push(std::mem::replace(
                &mut upstream.key_file,
                key_file(name).into(),
            ));
        }
        let modal = (self.controller.modal.as_ref()).map(|modal| {
            let ClientModal { profile, classes } = modal;
            SentModal {
                profile: profile.clone(),
                classes: classes.clone(),
            }
        });
        let controller = self.controller.name.clone();
        let sent = Sent {
            controller,
            upstreams,
            modal,
        };
        (sent, keys)
    }

    /// Reads `~/.modal.toml` if Modal is configured and the file exists.
    pub(crate) fn modal_file(&self) -> Result<Option<Vec<u8>>, String> {
        if self.controller.modal.is_none() {
            return Ok(None);
        }
        let name = &self.controller.name;
        let path =
            crate::home(&format!("remove `[controllers.{name}.modal]`"))?.join(".modal.toml");
        if !path.try_exists().context(path.display())? {
            return Ok(None);
        }
        let read = fs::read(&path).map_err(|error| {
            format!(
                "Modal's configuration file {} can't be read ({error}): let this user read it",
                path.display()
            )
        })?;
        Ok(Some(read))
    }
}

fn key_file(name: &Name) -> String {
    format!("{name}.key")
}

fn unique(upstreams: &Upstreams) -> Result<(), String> {
    let mut models = BTreeSet::new();
    for upstream in upstreams.0.values() {
        let listed = &upstream.models;
        if let Some(model) = listed.iter().find(|model| !models.insert(&model.name)) {
            return Err(format!(
                "`{}` is listed more than once: list each model once, under the upstream that \
                 serves it",
                model.name.as_str().escape_debug()
            ));
        }
    }
    Ok(())
}
