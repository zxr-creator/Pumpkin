//! Running build process lifecycle: scratch directories, process-group cancellation on drop,
//! completion reaping, and failure output reporting.

use std::fs::{self, File, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::time::Duration;
use std::{io, str};

use stdx::Context as _;
use stdx::terminal::Relay;
use tempfile::TempDir;

use super::Built;
use crate::buildkit::{RegistryTargets, lookup_registry_targets, parse_metadata_digest};
use crate::registry::Tag;

const CANCEL_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(crate) enum Scratch {
    Shared(TempDir),
    Split { build: TempDir, stage: TempDir },
}

impl Scratch {
    pub(crate) fn make(build_dir: &Path, staging: &crate::Staging) -> Result<Self, String> {
        let build = make_scratch(build_dir, "build")?;
        match staging {
            crate::Staging::InEngineDir => Ok(Self::Shared(build)),
            crate::Staging::Separate(stage_dir) => match make_scratch(stage_dir, "stage") {
                Ok(stage) => Ok(Self::Split { build, stage }),
                Err(error) => removed(build, "build", Err(error)),
            },
        }
    }

    pub(crate) fn build_dir(&self) -> &Path {
        match self {
            Self::Shared(build) | Self::Split { build, .. } => build.path(),
        }
    }

    pub(crate) fn stage_dir(&self) -> &Path {
        match self {
            Self::Shared(dir) | Self::Split { stage: dir, .. } => dir.path(),
        }
    }

    pub(crate) fn remove<T>(self, done: Result<T, String>) -> Result<T, String> {
        match self {
            Self::Shared(build) => removed(build, "build", done),
            Self::Split { build, stage } => {
                let done = removed(stage, "stage", done);
                removed(build, "build", done)
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum BuildOutput {
    /// An image in local containerd or Docker's image store, by its local name.
    Local { name: String, logical_tag: String },
    Registry {
        targets: Box<RegistryTargets>,
        tag: Tag,
        logical_tag: String,
    },
}

#[derive(Debug)]
pub(crate) struct ChildGroup {
    child: Child,
    reaped: bool,
}

impl ChildGroup {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = stdx::process::terminate_group(&mut self.child, CANCEL_GRACE);
        }
    }
}

/// Running image build; dropping it terminates its process group before removing scratch files and
/// releasing its lock.
#[derive(Debug)]
pub struct Building {
    // Drop order: child group -> scratch -> inflight lock.
    pub(crate) child: ChildGroup,
    pub(crate) scratch: Scratch,
    pub(crate) recipe: String,
    /// The program that builds it, as its failure names it.
    pub(crate) program: &'static str,
    pub(crate) output: BuildOutput,
    pub(crate) _inflight_lock: Option<File>,
}

/// Cancels every build in `building` under one grace period and returns their keys in order.
pub fn cancel_all<K>(building: &mut Vec<(K, Building)>) -> Vec<K> {
    let mut drained = std::mem::take(building);
    let mut children: Vec<&mut Child> = drained
        .iter_mut()
        .filter(|(_, b)| !b.child.reaped)
        .map(|(_, b)| b.child.child_mut())
        .collect();
    let _ = stdx::process::terminate_groups(&mut children, CANCEL_GRACE);
    for (_, b) in &mut drained {
        b.child.mark_reaped();
    }
    drained.into_iter().map(|(key, _)| key).collect()
}

/// Waits until one build in `building` finishes, flushing failed output to stderr.
///
/// # Panics
///
/// Panics if `building` is empty.
pub fn finish<K>(building: &mut Vec<(K, Building)>) -> (K, Result<Built, String>) {
    let mut children: Vec<&mut Child> = building
        .iter_mut()
        .map(|(_, b)| b.child.child_mut())
        .collect();
    let (index, status) = stdx::process::wait_any(&mut children);
    let (key, ended) = building.remove(index);
    (key, finish_ended(ended, status))
}

/// Non-blocking [`finish`].
pub fn try_finish<K>(building: &mut Vec<(K, Building)>) -> Option<(K, Result<Built, String>)> {
    let mut children: Vec<&mut Child> = building
        .iter_mut()
        .map(|(_, b)| b.child.child_mut())
        .collect();
    let (index, status) = stdx::process::try_wait_any(&mut children)?;
    let (key, ended) = building.remove(index);
    Some((key, finish_ended(ended, status)))
}

fn finish_ended(mut ended: Building, status: io::Result<ExitStatus>) -> Result<Built, String> {
    let program = ended.program;
    let built = match status {
        Ok(status) => {
            ended.child.mark_reaped();
            if status.success() {
                ended.built()
            } else {
                match ended.recover_immutable() {
                    Some(built) => Ok(built),
                    None => ended.shown().and_then(|output| {
                        let advice = match output {
                            FailureOutput::NoSpace => {
                                "the build ran out of disk space: move large weights or datasets \
                                 into Pumpkin assets, or free space on the engine's disk"
                                    .to_owned()
                            }
                            FailureOutput::Other => format!("fix what {program} reports"),
                        };
                        Err(format!(
                            "`{program}` of {} failed with {status}: its output above says why: \
                             {advice}",
                            ended.recipe
                        ))
                    }),
                }
            }
        }
        Err(error) => {
            let _ = stdx::process::terminate_group(ended.child.child_mut(), CANCEL_GRACE);
            ended.child.mark_reaped();
            Err(format!(
                "`{program}` of {} can't be waited for, so it is killed: {error}",
                ended.recipe
            ))
        }
    };
    let Building {
        child,
        scratch,
        _inflight_lock: lock,
        ..
    } = ended;
    drop(child);
    let result = scratch.remove(built);
    drop(lock);
    result
}

impl Building {
    fn shown(&self) -> Result<FailureOutput, String> {
        let path = self.scratch.build_dir().join("output");
        let mut output = File::open(&path).context(path.display())?;
        let mut relay = Relay::new(io::stderr().lock());
        let mut scanner = EnospcScan::new();
        let mut buf = [0_u8; 8192];
        loop {
            match io::Read::read(&mut output, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    scanner.push(&buf[..n]);
                    // Showing the output is best effort: the build's outcome stands either way.
                    let _ = relay.write_all(&buf[..n]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = relay.end_line();
        Ok(scanner.outcome())
    }

    fn recover_immutable(&self) -> Option<Built> {
        let BuildOutput::Registry {
            targets,
            tag,
            logical_tag,
        } = &self.output
        else {
            return None;
        };
        let found = lookup_registry_targets(targets, tag).ok().flatten()?;
        Some(Built::in_registry(
            found,
            logical_tag.clone(),
            targets.primary(),
        ))
    }

    fn built(&self) -> Result<Built, String> {
        let metadata = self.scratch.build_dir().join("metadata.json");
        let bytes = fs::read(&metadata).map_err(|error| {
            format!(
                "the metadata `buildctl build` wrote can't be read from {}: {error}: the build \
                 should have written it there",
                metadata.display()
            )
        })?;
        let image = parse_metadata_digest(&bytes, &metadata)?;
        match &self.output {
            BuildOutput::Local { name, logical_tag } => {
                Ok(Built::local(image, logical_tag.clone(), name.clone()))
            }
            BuildOutput::Registry {
                targets,
                tag: _,
                logical_tag,
            } => Ok(Built::in_registry(
                image,
                logical_tag.clone(),
                targets.primary(),
            )),
        }
    }
}

pub(crate) fn in_scratch<T>(
    dir: &Path,
    task: &str,
    run: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    let scratch = make_scratch(dir, task)?;
    let done = run(scratch.path());
    removed(scratch, task, done)
}

fn make_scratch(dir: &Path, task: &str) -> Result<TempDir, String> {
    fs::create_dir_all(dir).context(dir.display())?;
    sweep_dir(dir);
    tempfile::Builder::new()
        .prefix(&format!("pumpkin-{task}-{}-", std::process::id()))
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(dir)
        .map_err(|error| {
            format!(
                "a directory for the {task} can't be made in {}: {error}: let this user make one \
                 there",
                dir.display()
            )
        })
}

/// Removes scratch directories in `dir` left behind by ended processes of this user.
pub fn sweep_dir(dir: &Path) {
    let Ok(self_meta) = fs::metadata("/proc/self") else {
        return;
    };
    let uid = self_meta.uid();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(scratch_pid) else {
            continue;
        };
        let ended = !Path::new("/proc").join(pid.to_string()).exists();
        let path = entry.path();
        let theirs =
            fs::symlink_metadata(&path).is_ok_and(|found| found.is_dir() && found.uid() == uid);
        if ended && theirs {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn scratch_pid(name: &str) -> Option<u32> {
    let mut words = name.rsplitn(3, '-');
    let (word, pid, task) = (words.next()?, words.next()?, words.next()?);
    let task = task.strip_prefix("pumpkin-")?;
    let named = !task.is_empty() && task.bytes().all(|b| b.is_ascii_lowercase());
    let digits = !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit());
    (named && digits && !word.is_empty()).then(|| pid.parse().ok())?
}

fn removed<T>(scratch: TempDir, task: &str, done: Result<T, String>) -> Result<T, String> {
    let path = scratch.path().to_owned();
    let left = |removing: io::Error| {
        format!(
            "{} can't be removed after the {task}: {removing}: remove it",
            path.display()
        )
    };
    match (done, scratch.close()) {
        (done, Ok(())) => done,
        (Ok(_), Err(removing)) => Err(left(removing)),
        (Err(error), Err(removing)) => Err(format!("{error}; and {}", left(removing))),
    }
}

const NO_SPACE: &[u8] = b"no space left on device";

enum FailureOutput {
    NoSpace,
    Other,
}

enum EnospcScan {
    Scanning(Vec<u8>),
    Found,
}

impl EnospcScan {
    fn new() -> Self {
        Self::Scanning(Vec::new())
    }

    fn push(&mut self, bytes: &[u8]) {
        let Self::Scanning(tail) = self else {
            return;
        };
        let mut window = Vec::with_capacity(tail.len() + bytes.len());
        window.extend_from_slice(tail);
        window.extend(bytes.iter().map(u8::to_ascii_lowercase));
        if window.windows(NO_SPACE.len()).any(|w| w == NO_SPACE) {
            *self = Self::Found;
            return;
        }
        let keep = NO_SPACE.len() - 1;
        let start = window.len().saturating_sub(keep);
        tail.clear();
        tail.extend_from_slice(&window[start..]);
    }

    fn outcome(self) -> FailureOutput {
        match self {
            Self::Found => FailureOutput::NoSpace,
            Self::Scanning(_) => FailureOutput::Other,
        }
    }
}
