//! BuildKit backend for exporting images to local containerd or OCI registries, through a
//! standalone daemon, or to the local Docker daemon's image store, through Docker's own BuildKit.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fmt::Write as _;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use recipe::Given;
use schema::ir::{Image, Sha256Digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stdx::process::{self, Bound, Echo, Environment, Run};
use stdx::{Context as _, WaitError};

use crate::build::{
    BUILD_TIME, Built, Recipe, Scratch, file_sha256, hex, in_scratch, set_build_time,
};
use crate::registry::{
    CredentialHelper, ManifestRef, Registry, RegistryAddress, RepositoryName, Tag,
};
use crate::{CALL_TIMEOUT, PUSH_TIMEOUT, Platform, Staging, fix_reported};

mod inflight;

pub use inflight::{PendingBuild, TryStarted};

const SANDBOXD_FORM: &str = "pumpkin-sandboxd/1";

/// [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606.html#section-2) non-routable domain prefix for
/// images exported into local containerd.
///
/// BuildKit's containerimage exporter writes `name=` verbatim into containerd while its
/// `docker-image://` resolver normalizes names with `ParseNormalizedNamed`, so an explicit
/// dotted domain guarantees exact lookup parity and never hits mDNS or Docker Hub.
const LOCAL_REGISTRY: &str = "pumpkin.invalid";

const WORKER_EXECUTOR_LABEL: &str = "org.mobyproject.buildkit.worker.executor";
const WORKER_CONTAINERD_NAMESPACE_LABEL: &str =
    "org.mobyproject.buildkit.worker.containerd.namespace";

/// Canonical containerd image name for a local build of `repository` and input `digest`.
pub fn local_image_name(repository: &str, digest: &Tag) -> String {
    format!("{LOCAL_REGISTRY}/{repository}:{digest}")
}

/// A validated BuildKit daemon address: `unix://<absolute-path>` or `tcp://<host>:<port>`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum BuildKitHost {
    Unix(PathBuf),
    Tcp(RegistryAddress),
}

impl fmt::Display for BuildKitHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
            Self::Tcp(address) => write!(f, "tcp://{address}"),
        }
    }
}

impl From<BuildKitHost> for String {
    fn from(host: BuildKitHost) -> Self {
        host.to_string()
    }
}

impl TryFrom<String> for BuildKitHost {
    type Error = String;

    fn try_from(host: String) -> Result<Self, Self::Error> {
        let refused = |why: &str| {
            format!(
                "`{}` is not a BuildKit host ({why}): give `unix://<absolute-path>` such as \
                 `unix:///run/buildkit/buildkitd.sock` or `tcp://<host>:<port>`",
                host.escape_debug()
            )
        };
        if host.is_empty() || host.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(refused("must not be empty or contain whitespace"));
        }
        if let Some(path) = host.strip_prefix("unix://") {
            if !path.starts_with('/') || path.len() < 2 {
                return Err(refused("unix socket path must be absolute"));
            }
            if path.contains("//") || path.ends_with('/') {
                return Err(refused(
                    "unix socket path must not contain empty segments or end with `/`",
                ));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if let Some(authority) = host.strip_prefix("tcp://") {
            let parsed = RegistryAddress::try_from(authority.to_owned())
                .map_err(|_| refused("invalid tcp host or port"))?;
            if !parsed.has_port() {
                return Err(refused("tcp address must include a port"));
            }
            return Ok(Self::Tcp(parsed));
        }
        Err(refused("scheme must be `unix://` or `tcp://`"))
    }
}

/// Configuration of a standalone BuildKit daemon (`[buildkit]`).
// Without `deny_unknown_fields`, so a controller's settings may add keys in a later minor.
#[derive(Clone, Debug, Deserialize)]
pub struct BuildKitConfig {
    pub host: BuildKitHost,
}

/// An OCI registry and repository to export a built image to.
#[derive(Clone, Debug)]
pub struct RegistryTarget {
    pub registry: Registry,
    pub repository: RepositoryName,
}

/// One or more deduplicated OCI registry targets sharing one transport scheme.
#[derive(Clone, Debug)]
pub struct RegistryTargets {
    primary: RegistryTarget,
    extra: Vec<RegistryTarget>,
}

impl RegistryTargets {
    pub fn single(primary: RegistryTarget) -> Self {
        Self {
            primary,
            extra: Vec::new(),
        }
    }

    pub fn new(primary: RegistryTarget, extra: Vec<RegistryTarget>) -> Result<Self, String> {
        let plain_http = primary.registry.is_plain_http();
        let mut deduped = Vec::with_capacity(extra.len());
        for target in extra {
            if target.registry.is_plain_http() != plain_http {
                return Err(format!(
                    "cannot export one image to both plain-HTTP and HTTPS registries (`{}` and \
                     `{}`)",
                    primary.registry.address(),
                    target.registry.address()
                ));
            }
            let duplicate = (target.registry.address() == primary.registry.address()
                && target.repository == primary.repository)
                || deduped.iter().any(|existing: &RegistryTarget| {
                    existing.registry.address() == target.registry.address()
                        && existing.repository == target.repository
                });
            if !duplicate {
                deduped.push(target);
            }
        }
        Ok(Self {
            primary,
            extra: deduped,
        })
    }

    pub fn primary(&self) -> &RegistryTarget {
        &self.primary
    }

    pub fn iter(&self) -> impl Iterator<Item = &RegistryTarget> {
        std::iter::once(&self.primary).chain(&self.extra)
    }

    pub fn len(&self) -> usize {
        1 + self.extra.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub(crate) fn is_plain_http(&self) -> bool {
        self.primary.registry.is_plain_http()
    }
}

/// Where a [`BuildKit`] builds.
#[derive(Debug)]
enum Builder {
    /// A standalone `buildkitd` daemon, reached through `buildctl`.
    Daemon(BuildKitHost),
    /// The local Docker daemon's own BuildKit, reached through `docker buildx build`, which keeps
    /// what it builds in Docker's image store, each image named in `registry`, a non-routable
    /// domain, as [`local_image_name`] names one in [`LOCAL_REGISTRY`].
    Docker { registry: String },
}

impl fmt::Display for Builder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daemon(host) => write!(f, "the BuildKit daemon at `{host}`"),
            Self::Docker { .. } => f.write_str("Docker's BuildKit"),
        }
    }
}

/// A BuildKit that builds images: a standalone `buildkitd` daemon reached through `buildctl`, or
/// Docker's own ([`BuildKit::docker`]).
#[derive(Debug)]
pub struct BuildKit {
    builder: Builder,
    platforms: Vec<Platform>,
    containerd_namespaces: Vec<String>,
    dir: PathBuf,
    staging: Staging,
}

pub(crate) struct LaunchSpec<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) given: &'a Given<&'a Built>,
    pub(crate) output_spec: &'a str,
    pub(crate) helpers: &'a BTreeMap<RegistryAddress, CredentialHelper>,
    pub(crate) prefer_local: bool,
    pub(crate) platform: &'a Platform,
}

impl BuildKit {
    /// Connects to the BuildKit daemon named by `config` and verifies that it is reachable.
    pub fn connect(config: BuildKitConfig, dir: &Path) -> Result<Self, String> {
        let host = config.host;
        let host_uri = host.to_string();
        let mut command = process::command("buildctl", Environment::Only(&["PATH"]));
        command.args([
            "--addr",
            &host_uri,
            "debug",
            "workers",
            "--format",
            "{{json .}}",
        ]);
        let output = process::run(
            &mut command,
            Run::new(Bound::Within(CALL_TIMEOUT), Echo::Silent).named("buildctl debug workers"),
        )
        .map_err(|error| {
            format!(
                "reaching BuildKit daemon at `{host}` failed: {}",
                fix_reported(&error)
            )
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let ParsedWorkers {
            platforms,
            containerd_namespaces,
        } = parse_workers(&stdout, &host)?;
        Ok(Self {
            builder: Builder::Daemon(host),
            platforms,
            containerd_namespaces,
            dir: dir.to_owned(),
            staging: Staging::InEngineDir,
        })
    }

    /// The local Docker daemon's BuildKit, which `docker buildx build` reaches as this user, with
    /// its scratch files in `dir`. It names each image it builds in the domain `<prefix>` then
    /// `pumpkin.invalid`, so `prefix` is lowercase ASCII letters, digits and `-`, as a domain's
    /// start may be. It fails unless the selected builder has Docker's own driver, `docker`, which
    /// keeps what it builds in Docker's image store, where `docker run` finds it.
    pub fn docker(dir: &Path, prefix: &str) -> Result<Self, String> {
        let domain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if !prefix.chars().all(domain) || prefix.starts_with('-') {
            return Err(format!(
                "`{}` can't start a domain that names images: use lowercase ASCII letters, digits \
                 and `-`, not first",
                prefix.escape_debug()
            ));
        }
        let mut command = process::command("docker", Environment::Inherited);
        command.args(["buildx", "inspect"]);
        let output = process::run(
            &mut command,
            Run::new(Bound::Within(CALL_TIMEOUT), Echo::Silent).named("docker buildx inspect"),
        )
        .map_err(|error| {
            format!(
                "reaching Docker's BuildKit failed: {}: expected `docker buildx` to work for this \
                 user",
                fix_reported(&error)
            )
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let driver = (stdout.lines())
            .find_map(|line| line.strip_prefix("Driver:"))
            .map(str::trim);
        if driver != Some("docker") {
            return Err(format!(
                "Docker's selected builder has the driver `{}`, which keeps what it builds apart \
                 from Docker's image store: select the daemon's own builder with `docker buildx \
                 use default`",
                driver.unwrap_or("unknown")
            ));
        }
        Ok(Self {
            builder: Builder::Docker {
                registry: format!("{prefix}{LOCAL_REGISTRY}"),
            },
            platforms: Vec::new(),
            containerd_namespaces: Vec::new(),
            dir: dir.to_owned(),
            staging: Staging::InEngineDir,
        })
    }

    /// Verifies that the daemon has a `[worker.containerd]` worker writing into `namespace`.
    pub fn check_containerd_worker(&self, namespace: &str) -> Result<(), String> {
        let host = self.daemon()?;
        if self.containerd_namespaces.iter().any(|ns| ns == namespace) {
            return Ok(());
        }
        if self.containerd_namespaces.is_empty() {
            return Err(format!(
                "the BuildKit daemon at `{host}` has no containerd worker: enable \
                 `[worker.containerd]` with `namespace = \"{namespace}\"` in `buildkitd.toml`"
            ));
        }
        Err(format!(
            "the BuildKit daemon at `{host}` uses containerd namespace(s) {} instead of \
             `{namespace}`: set `[worker.containerd] namespace = \"{namespace}\"` in \
             `buildkitd.toml` or match `[containerd] namespace`",
            self.containerd_namespaces.join(", ")
        ))
    }

    /// The standalone daemon it builds on; fails for Docker's BuildKit, which exports only into
    /// Docker's image store.
    fn daemon(&self) -> Result<&BuildKitHost, String> {
        match &self.builder {
            Builder::Daemon(host) => Ok(host),
            Builder::Docker { .. } => Err(
                "Docker's BuildKit exports only into Docker's image store: name a standalone \
                 BuildKit daemon in `[buildkit]` to export to containerd or a registry"
                    .to_owned(),
            ),
        }
    }

    /// Whether it builds on Docker's BuildKit ([`BuildKit::docker`]).
    pub(crate) fn is_docker(&self) -> bool {
        matches!(self.builder, Builder::Docker { .. })
    }

    /// The name in Docker's image store of a build of `repository` with input `digest`, as
    /// [`local_image_name`] names one in local containerd, but in the domain that
    /// [`BuildKit::docker`] was given.
    pub(crate) fn docker_image_name(&self, repository: &str, digest: &Tag) -> String {
        match &self.builder {
            Builder::Docker { registry } => format!("{registry}/{repository}:{digest}"),
            Builder::Daemon(_) => local_image_name(repository, digest),
        }
    }

    /// Stages build contexts in `dir`, keeping them off the builder's own directory.
    #[must_use]
    pub fn with_staging_dir(mut self, dir: PathBuf) -> Self {
        self.staging = if dir == self.dir {
            Staging::InEngineDir
        } else {
            Staging::Separate(dir)
        };
        self
    }

    fn check_platform_supported(&self, platform: &Platform) -> Result<(), String> {
        if self.platforms.is_empty() || self.platforms.contains(platform) {
            return Ok(());
        }
        let supported = self
            .platforms
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!(
            "{} does not support `{platform}` (supported: {supported})",
            self.builder,
        ))
    }

    pub(crate) fn launch_staged(
        &self,
        scratch: &Scratch,
        stage: &Path,
        launch: &LaunchSpec<'_>,
    ) -> Result<std::process::Child, String> {
        let (dockerfile_dir, filename) = match launch.recipe {
            Recipe::File(path) => (stage, path.as_str()),
            Recipe::Text(_) => (scratch.build_dir(), "Dockerfile"),
        };
        let host = match &self.builder {
            Builder::Daemon(host) => host,
            Builder::Docker { .. } => {
                let dockerfile = dockerfile_dir.join(filename);
                return launch_docker(scratch, stage, &dockerfile, launch);
            }
        };
        let docker_cfg = scratch.build_dir().join("docker");
        write_docker_config(&docker_cfg, launch.helpers)?;

        let mut opts = buildctl_opts_for_given(launch.given);
        if launch.prefer_local {
            opts.extend(["--opt".to_owned(), "image-resolve-mode=local".to_owned()]);
        }
        opts.extend([
            "--opt".to_owned(),
            format!("filename={filename}"),
            "--opt".to_owned(),
            format!("platform={}", launch.platform),
            "--opt".to_owned(),
            format!("build-arg:SOURCE_DATE_EPOCH={}", BUILD_TIME.as_secs()),
        ]);
        let metadata = scratch.build_dir().join("metadata.json");
        let context_mount = local_mount("context", stage);
        let dockerfile_mount = local_mount("dockerfile", dockerfile_dir);
        let args = [
            OsStr::new("build"),
            OsStr::new("--progress=plain"),
            OsStr::new("--frontend=dockerfile.v0"),
            OsStr::new("--local"),
            context_mount.as_os_str(),
            OsStr::new("--local"),
            dockerfile_mount.as_os_str(),
            OsStr::new("--output"),
            OsStr::new(launch.output_spec),
            OsStr::new("--metadata-file"),
            metadata.as_os_str(),
        ]
        .into_iter()
        .chain(opts.iter().map(OsStr::new));

        let output = scratch.build_dir().join("output");
        let file = File::create(&output).context(output.display())?;
        let errors = file.try_clone().context(output.display())?;
        let mut command = buildctl_command(host, &docker_cfg, args);
        stdx::process::spawn_group(&mut command, Stdio::null(), file.into(), errors.into())
    }

    /// Ensures an image holding `binaries` for [`Platform::sandboxd`] is present in `target`,
    /// building and exporting it if absent.
    pub fn publish_sandboxd(
        &self,
        binaries: &[(&str, &Path)],
        target: &RegistryTarget,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<String, WaitError> {
        if interrupted() {
            return Err(WaitError::Interrupted);
        }
        let platform = Platform::sandboxd();
        self.daemon().map_err(WaitError::Failed)?;
        self.check_platform_supported(&platform)
            .map_err(WaitError::Failed)?;
        let tag = sandboxd_tag(binaries).map_err(WaitError::Failed)?;
        if let Some(found) = target
            .registry
            .manifest_digest(&target.repository, ManifestRef::Tag(&tag))
            .map_err(WaitError::Failed)?
        {
            return Ok(target.registry.reference(&target.repository, &found));
        }
        if interrupted() {
            return Err(WaitError::Interrupted);
        }
        let built = in_scratch(&self.dir, "sandboxd", |scratch| {
            self.build_sandboxd_in(scratch, binaries, target, &tag)
        });
        built.map_err(WaitError::Failed)
    }

    fn build_sandboxd_in(
        &self,
        scratch: &Path,
        binaries: &[(&str, &Path)],
        target: &RegistryTarget,
        tag: &Tag,
    ) -> Result<String, String> {
        let host = self.daemon()?;
        let targets = RegistryTargets::single(target.clone());
        let helpers = collect_target_helpers(&targets);
        // Named by tag so BuildKit's filesync cache never mistakes different binaries with
        // identical size and BUILD_TIME mtime for unchanged files.
        let stage = scratch.join(tag.as_str());
        stage_sandboxd(&stage, binaries)?;
        let docker_cfg = scratch.join("docker");
        write_docker_config(&docker_cfg, &helpers)?;
        let metadata = scratch.join("metadata.json");
        let target_ref = format!("{}/{}:{tag}", target.registry.address(), target.repository);
        let output_spec = registry_output_spec(&targets, tag);
        let time = format!("build-arg:SOURCE_DATE_EPOCH={}", BUILD_TIME.as_secs());
        let platform = format!("platform={}", Platform::sandboxd());
        let context_mount = local_mount("context", &stage);
        let dockerfile_mount = local_mount("dockerfile", &stage);
        let mut command = buildctl_command(
            host,
            &docker_cfg,
            [
                OsStr::new("build"),
                OsStr::new("--progress=plain"),
                OsStr::new("--frontend=dockerfile.v0"),
                OsStr::new("--local"),
                context_mount.as_os_str(),
                OsStr::new("--local"),
                dockerfile_mount.as_os_str(),
                OsStr::new("--opt"),
                OsStr::new("filename=Dockerfile"),
                OsStr::new("--opt"),
                OsStr::new(&platform),
                OsStr::new("--opt"),
                OsStr::new(&time),
                OsStr::new("--output"),
                OsStr::new(&output_spec),
                OsStr::new("--metadata-file"),
                metadata.as_os_str(),
            ],
        );
        match process::run(
            &mut command,
            Run::new(Bound::Within(PUSH_TIMEOUT), Echo::Silent).named("buildctl build"),
        ) {
            Ok(_) => {
                let bytes = fs::read(&metadata).context(metadata.display())?;
                let image = parse_metadata_digest(&bytes, &metadata)?;
                Ok(target.registry.reference(&target.repository, &image))
            }
            Err(error) => {
                if let Ok(Some(found)) = target
                    .registry
                    .manifest_digest(&target.repository, ManifestRef::Tag(tag))
                {
                    return Ok(target.registry.reference(&target.repository, &found));
                }
                Err(format!(
                    "building and pushing sandboxd image `{target_ref}` failed: {}",
                    fix_reported(&error)
                ))
            }
        }
    }
}

#[derive(Deserialize)]
struct WorkerInfo {
    #[serde(default)]
    platforms: Option<Vec<WorkerPlatform>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct WorkerPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

struct ParsedWorkers {
    platforms: Vec<Platform>,
    containerd_namespaces: Vec<String>,
}

fn parse_workers(stdout: &str, host: &BuildKitHost) -> Result<ParsedWorkers, String> {
    let workers: Option<Vec<WorkerInfo>> = serde_json::from_str(stdout).map_err(|error| {
        format!(
            "`buildctl debug workers --format '{{{{json .}}}}'` for `{host}` printed invalid \
             JSON: {error}"
        )
    })?;
    let workers = workers.unwrap_or_default();
    if workers.is_empty() {
        return Err(format!(
            "the BuildKit daemon at `{host}` reports no workers: check `buildkitd` configuration"
        ));
    }
    let mut platforms = Vec::new();
    let mut containerd_namespaces = Vec::new();
    for worker in workers {
        if let Some(labels) = &worker.labels
            && labels.get(WORKER_EXECUTOR_LABEL).map(String::as_str) == Some("containerd")
            && let Some(ns) = labels.get(WORKER_CONTAINERD_NAMESPACE_LABEL)
            && !ns.is_empty()
            && !containerd_namespaces.contains(ns)
        {
            containerd_namespaces.push(ns.clone());
        }
        for platform in worker.platforms.unwrap_or_default() {
            if platform.os.is_empty() || platform.architecture.is_empty() {
                continue;
            }
            let parsed = Platform::new(platform.os, platform.architecture);
            if !platforms.contains(&parsed) {
                platforms.push(parsed);
            }
        }
    }
    Ok(ParsedWorkers {
        platforms,
        containerd_namespaces,
    })
}

pub(crate) fn lookup_registry_targets(
    targets: &RegistryTargets,
    tag: &Tag,
) -> Result<Option<Image>, String> {
    let mut present: Vec<(&RegistryTarget, Image)> = Vec::new();
    let mut missing: Vec<&RegistryTarget> = Vec::new();
    for target in targets.iter() {
        let Some(digest) = target
            .registry
            .manifest_digest(&target.repository, ManifestRef::Tag(tag))?
        else {
            missing.push(target);
            continue;
        };
        if let Some((first_target, first_digest)) = present.first()
            && *first_digest != digest
        {
            return Err(format!(
                "targets `{}/{}:{tag}` ({first_digest}) and `{}/{}:{tag}` ({digest}) hold \
                 different manifests for the same build inputs: re-tag or remove one so both \
                 repositories agree",
                first_target.registry.address(),
                first_target.repository,
                target.registry.address(),
                target.repository,
            ));
        }
        present.push((target, digest));
    }
    if present.is_empty() {
        return Ok(None);
    }
    if !missing.is_empty() {
        let held = present
            .iter()
            .map(|(target, digest)| {
                format!(
                    "`{}/{}:{tag}` ({digest})",
                    target.registry.address(),
                    target.repository,
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let absent = missing
            .iter()
            .map(|target| {
                format!(
                    "`{}/{}:{tag}`",
                    target.registry.address(),
                    target.repository
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "tag `{tag}` is already present in {held} but missing from {absent}: copy that \
             manifest to each missing repository or remove the existing tag before rebuilding"
        ));
    }
    Ok(present.into_iter().next().map(|(_, digest)| digest))
}

#[derive(Deserialize)]
struct MetadataFile {
    #[serde(rename = "containerimage.digest")]
    digest: Option<String>,
}

pub(crate) fn parse_metadata_digest(bytes: &[u8], path: &Path) -> Result<Image, String> {
    let parsed: MetadataFile = serde_json::from_slice(bytes).map_err(|error| {
        format!(
            "the metadata `buildctl build` wrote to {} isn't valid JSON: {error}",
            path.display()
        )
    })?;
    let Some(digest) = parsed.digest else {
        return Err(format!(
            "the metadata `buildctl build` wrote to {} has no `containerimage.digest`",
            path.display()
        ));
    };
    Image::try_from(digest.trim().to_owned())
}

/// Starts `docker buildx build` of `stage`, with the recipe at `dockerfile`, as `launch` says, in
/// its own process group, writing its output to the scratch's `output`.
fn launch_docker(
    scratch: &Scratch,
    stage: &Path,
    dockerfile: &Path,
    launch: &LaunchSpec<'_>,
) -> Result<std::process::Child, String> {
    let Given {
        target,
        args,
        contexts,
    } = launch.given;
    let mut words: Vec<OsString> = [
        "buildx",
        "build",
        "--progress=plain",
        "--provenance=false",
        "--platform",
    ]
    .map(OsString::from)
    .into();
    words.push(launch.platform.to_string().into());
    words.extend(["--file".into(), dockerfile.as_os_str().to_owned()]);
    let time = format!("SOURCE_DATE_EPOCH={}", BUILD_TIME.as_secs());
    words.extend(["--build-arg".into(), time.into()]);
    if let Some(target) = target {
        words.extend(["--target".into(), target.to_string().into()]);
    }
    for (name, value) in args {
        words.extend(["--build-arg".into(), format!("{name}={value}").into()]);
    }
    for (name, built) in contexts {
        let context = format!("{name}=docker-image://{}", built.context_ref());
        words.extend(["--build-context".into(), context.into()]);
    }
    let metadata = scratch.build_dir().join("metadata.json");
    words.extend([
        "--output".into(),
        launch.output_spec.into(),
        "--metadata-file".into(),
        metadata.into_os_string(),
        stage.as_os_str().to_owned(),
    ]);
    let output = scratch.build_dir().join("output");
    let file = File::create(&output).context(output.display())?;
    let errors = file.try_clone().context(output.display())?;
    // Inherited, so that `docker` finds its daemon and configuration as this user's other
    // commands do.
    let mut command = process::command("docker", Environment::Inherited);
    command.args(words);
    stdx::process::spawn_group(&mut command, Stdio::null(), file.into(), errors.into())
}

fn local_mount(name: &str, dir: &Path) -> OsString {
    let mut arg = OsString::from(name);
    arg.push("=");
    arg.push(dir);
    arg
}

fn buildctl_opts_for_given(given: &Given<&Built>) -> Vec<String> {
    let Given {
        target,
        args,
        contexts,
    } = given;
    let mut opts: Vec<String> = Vec::new();
    if let Some(target) = target {
        opts.extend(["--opt".to_owned(), format!("target={target}")]);
    }
    for (name, value) in args {
        opts.extend(["--opt".to_owned(), format!("build-arg:{name}={value}")]);
    }
    for (name, built) in contexts {
        opts.extend([
            "--opt".to_owned(),
            format!("context:{name}=docker-image://{}", built.context_ref()),
        ]);
    }
    opts
}

/// The output of a build into Docker's image store, named `name`.
pub(crate) fn docker_output_spec(name: &str) -> String {
    format!("type=image,name={name}")
}

pub(crate) fn local_output_spec(name: &str) -> String {
    format!(
        "type=image,name={name},unpack=true,compression=zstd,oci-mediatypes=true,\
         force-compression=true"
    )
}

pub(crate) fn registry_output_spec(targets: &RegistryTargets, tag: &Tag) -> String {
    let names = targets
        .iter()
        .map(|target| format!("{}/{}:{tag}", target.registry.address(), target.repository))
        .collect::<Vec<_>>()
        .join(",");
    let name_field = if targets.len() > 1 {
        format!("\"name={names}\"")
    } else {
        format!("name={names}")
    };
    let insecure = if targets.is_plain_http() {
        ",registry.insecure=true"
    } else {
        ""
    };
    format!(
        "type=image,{name_field},push=true,compression=zstd,oci-mediatypes=true,\
         force-compression=true{insecure}"
    )
}

fn collect_target_helpers(
    targets: &RegistryTargets,
) -> BTreeMap<RegistryAddress, CredentialHelper> {
    let mut helpers = BTreeMap::new();
    for target in targets.iter() {
        if let Some(helper) = target.registry.credential_helper() {
            helpers.insert(target.registry.address().clone(), helper.clone());
        }
    }
    helpers
}

pub(crate) fn collect_helpers(
    targets: &RegistryTargets,
    given: &Given<&Built>,
) -> BTreeMap<RegistryAddress, CredentialHelper> {
    let mut helpers = collect_target_helpers(targets);
    for built in given.contexts.values() {
        if let Some((address, helper)) = built.registry_auth() {
            helpers.insert(address.clone(), helper.clone());
        }
    }
    helpers
}

fn write_docker_config(
    dir: &Path,
    helpers: &BTreeMap<RegistryAddress, CredentialHelper>,
) -> Result<(), String> {
    fs::create_dir_all(dir).context(dir.display())?;
    fs::set_permissions(dir, Permissions::from_mode(0o700)).context(dir.display())?;
    let json = if helpers.is_empty() {
        serde_json::json!({})
    } else {
        let map: serde_json::Map<String, serde_json::Value> = helpers
            .iter()
            .map(|(addr, helper)| {
                (
                    crate::registry::docker_credential_key(addr).to_owned(),
                    serde_json::Value::String(helper.as_str().to_owned()),
                )
            })
            .collect();
        serde_json::json!({ "credHelpers": map })
    };
    let path = dir.join("config.json");
    fs::write(&path, format!("{json}\n")).context(path.display())?;
    Ok(())
}

fn buildctl_command<I, S>(host: &BuildKitHost, docker_config: &Path, args: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    // Inherit the environment so credential helpers see cloud/SSL/proxy vars, while pointing
    // `buildctl` explicitly at `host` and isolating registry auth to `docker_config`.
    let mut command = process::command("buildctl", Environment::Inherited);
    command
        .env("DOCKER_CONFIG", docker_config)
        .env_remove("DOCKER_AUTH_CONFIG")
        .env_remove("BUILDKIT_HOST")
        .arg("--addr")
        .arg(host.to_string())
        .args(args);
    command
}

/// Computes the deterministic OCI tag for a `sandboxd` image holding `binaries`.
pub fn sandboxd_tag(binaries: &[(&str, &Path)]) -> Result<Tag, String> {
    let mut hasher = Sha256::new();
    hasher.update(SANDBOXD_FORM.as_bytes());
    hasher.update(b"\n");
    for &(in_image, path) in binaries {
        if in_image.is_empty()
            || !in_image.starts_with('/')
            || in_image.contains(|c: char| c.is_whitespace() || c.is_control())
        {
            return Err(format!(
                "`{}` is not a valid absolute image path for sandboxd",
                in_image.escape_debug()
            ));
        }
        let sha = file_sha256(path).context(path.display())?;
        hasher.update(in_image.as_bytes());
        hasher.update(b" ");
        hasher.update(hex(sha).as_bytes());
        hasher.update(b"\n");
    }
    let digest = Sha256Digest::from(<[u8; 32]>::from(hasher.finalize()));
    Ok(Tag::from(&digest))
}

fn stage_sandboxd(stage: &Path, binaries: &[(&str, &Path)]) -> Result<(), String> {
    fs::create_dir(stage).context(stage.display())?;
    fs::set_permissions(stage, Permissions::from_mode(0o755)).context(stage.display())?;
    let mut recipe = String::from("FROM scratch\n");
    for (index, &(in_image, path)) in binaries.iter().enumerate() {
        let name = format!("bin{index}");
        let dst = stage.join(&name);
        fs::copy(path, &dst).context(format!("{} to {}", path.display(), dst.display()))?;
        fs::set_permissions(&dst, Permissions::from_mode(0o755)).context(dst.display())?;
        set_build_time(&dst)?;
        let _ = writeln!(recipe, "COPY {name} {in_image}");
    }
    let dockerfile = stage.join("Dockerfile");
    fs::write(&dockerfile, &recipe).context(dockerfile.display())?;
    set_build_time(&dockerfile)?;
    set_build_time(stage)?;
    Ok(())
}
