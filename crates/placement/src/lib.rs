//! Assign each workflow role to the smallest sandbox class it fits.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use schema::ir::{Gpu, JsonPointer, Name};
use schema::words;
use schema::workflow::{At, Class, Offers, ParseError, ParseErrors, Sandbox, Workflow};

mod misfit;
mod placed;
mod policy;

pub use placed::{ByProvider, Placed, Placement};
pub use policy::{Classes, CompanionLimit, Host, Policy};

/// A provider's classes and the rules shared by those classes.
pub struct Offer<'a> {
    pub classes: &'a BTreeMap<Name, Class>,
    pub policy: Policy,
}

impl Offer<'_> {
    /// A provider that can declare any class and imposes no additional limits.
    pub fn declared(classes: &BTreeMap<Name, Class>) -> Offer<'_> {
        Offer {
            classes,
            policy: Policy {
                classes: Classes::Configurable(|_, _| true),
                companions: None,
                asset_path: None,
                gpus: None,
            },
        }
    }
}

/// Chooses the eligible class with the least memory, then the least CPU.
/// Provider and class names break ties.
///
/// Returns the used providers or reports all unplaced roles in declaration order.
pub fn place<P>(
    workflow: Workflow,
    offered: BTreeMap<Name, P>,
    offer: impl Fn(&P) -> Offer<'_>,
) -> Result<(Placed, ByProvider<P>), ParseErrors> {
    let mut policies = Vec::new();
    let mut candidates = Vec::new();
    for (provider, offering) in &offered {
        let Offer { classes, policy } = offer(offering);
        policies.push((provider, policy));
        for (class, declared) in classes {
            candidates.push((
                Candidate {
                    provider,
                    class,
                    policy,
                },
                declared,
            ));
        }
    }
    candidates.sort_by_key(|(c, declared)| {
        (
            declared.offers.memory_bytes,
            declared.offers.cpu_millis,
            c.provider,
            c.class,
        )
    });
    let placements = workflow.check_roles(|(role, sandbox)| {
        let (c, declared) = select(sandbox, workflow.companions(role), &candidates, &policies)?;
        Ok(Placement {
            provider: c.provider.clone(),
            class: c.class.clone(),
            startup: Duration::from_secs(declared.startup_seconds.get()),
        })
    })?;
    let used: BTreeSet<_> = placements.values().map(|p| &p.provider).collect();
    let providers = offered
        .into_iter()
        .filter(|(name, _)| used.contains(name))
        .collect();
    Ok((
        Placed {
            workflow,
            placements,
        },
        ByProvider(providers),
    ))
}

impl Host {
    /// Checks `classes`, each a class's name and its GPUs, if any, before their CPU, memory and
    /// CPU flags have been measured.
    pub fn check(
        &self,
        workflow: &Workflow,
        provider: &Name,
        classes: &[(Name, Option<Gpu>)],
    ) -> Result<(), ParseErrors> {
        let candidates: Vec<_> = (classes.iter())
            .map(|(class, gpu)| {
                let candidate = Candidate {
                    provider,
                    class,
                    policy: self.policy,
                };
                (candidate, Facts::Unmeasured(self, gpu.as_ref()))
            })
            .collect();
        workflow
            .check_roles(|(role, sandbox)| {
                select(
                    sandbox,
                    workflow.companions(role),
                    &candidates,
                    &[(provider, self.policy)],
                )
                .map(drop)
            })
            .map(drop)
    }
}

struct Candidate<'a> {
    provider: &'a Name,
    class: &'a Name,
    policy: Policy,
}

impl Candidate<'_> {
    fn name(&self) -> String {
        format!("`{}/{}`", self.provider, self.class)
    }
}

#[derive(Clone, Copy)]
enum Facts<'a> {
    Declared(&'a Offers),
    /// A class of a host, and its GPUs, if any.
    Unmeasured(&'a Host, Option<&'a Gpu>),
}

impl<'a> From<&'a Class> for Facts<'a> {
    fn from(class: &'a Class) -> Self {
        Self::Declared(&class.offers)
    }
}

struct Rejected<'a> {
    candidate: &'a Candidate<'a>,
    unmet: Vec<misfit::Need<'a>>,
    features: Vec<(Feature, String)>,
}

fn select<'a, T>(
    sandbox: &Sandbox,
    companions: usize,
    candidates: &'a [(Candidate<'a>, T)],
    policies: &[(&Name, Policy)],
) -> Result<&'a (Candidate<'a>, T), Box<ParseError>>
where
    T: Copy + Into<Facts<'a>>,
{
    let mut rejected = Vec::new();
    for entry @ (candidate, offer) in candidates {
        let facts = (*offer).into();
        let unmet = misfit::unmet(&sandbox.needs, facts);
        let features = features(sandbox, companions, candidate.policy, facts);
        if unmet.is_empty() && features.is_empty() {
            return Ok(entry);
        }
        rejected.push(Rejected {
            candidate,
            unmet,
            features,
        });
    }
    // Keep error messages in name order even when class sizes change.
    rejected.sort_by_key(|r| (r.candidate.provider, r.candidate.class));
    Err(Box::new(refusal(sandbox, companions, rejected, policies)))
}

enum Feature {
    Companions(usize),
    Assets,
    AssetPath { index: usize },
}

impl Feature {
    fn at(&self, sandbox: &Sandbox, companions: usize) -> (JsonPointer, Option<String>) {
        let at = sandbox.at();
        match self {
            Self::Companions(_) => (
                at.token("runtime").token("runner").token("companions"),
                Some(words::counted(companions, "companion")),
            ),
            Self::Assets => {
                let paths: Vec<_> = sandbox
                    .assets
                    .iter()
                    .map(|a| format!("`{}`", a.path))
                    .collect();
                let label = format!(
                    "{} at {}",
                    words::counted(paths.len(), "asset"),
                    paths.join(", ")
                );
                (at.token("assets"), Some(label))
            }
            Self::AssetPath { index } => (
                at.token("assets").token(index).token("path"),
                Some(sandbox.assets[*index].path.to_string()),
            ),
        }
    }
}

fn features(
    sandbox: &Sandbox,
    companions: usize,
    policy: Policy,
    facts: Facts<'_>,
) -> Vec<(Feature, String)> {
    let (holds_companions, holds_assets) = match facts {
        Facts::Declared(offers) => (offers.companions, offers.assets),
        Facts::Unmeasured(host, _) => (host.companions, host.assets),
    };
    let mut reasons = Vec::new();
    if companions > 0 {
        let excess = if holds_companions {
            policy.companions.and_then(|limit| {
                let resources = sandbox.needs.resources();
                let held = limit.exceeded(resources, companions)?;
                Some((held, (limit.explain)(resources, held)))
            })
        } else {
            Some((0, "holds no companions".to_owned()))
        };
        if let Some((held, reason)) = excess {
            reasons.push((Feature::Companions(held), reason));
        }
    }
    if !sandbox.assets.is_empty() && !holds_assets {
        reasons.push((Feature::Assets, "holds no assets".to_owned()));
    } else if let Some(check) = policy.asset_path {
        for (index, asset) in sandbox.assets.iter().enumerate() {
            if let Err(reason) = check(&asset.path) {
                reasons.push((
                    Feature::AssetPath { index },
                    format!("holds no asset at `{}`: {reason}", asset.path),
                ));
            }
        }
    }
    reasons
}

fn refusal(
    sandbox: &Sandbox,
    companions: usize,
    rejected: Vec<Rejected<'_>>,
    policies: &[(&Name, Policy)],
) -> ParseError {
    let needs = &sandbox.needs;
    let fitting: Vec<_> = rejected.iter().filter(|r| r.unmet.is_empty()).collect();
    let mut help = change_features(&fitting);
    help.extend(add_gpus(sandbox, &rejected, policies));
    help.extend(add_class(sandbox, companions, policies));
    help.extend(misfit::changes(sandbox, companions, &rejected));
    if help.is_empty()
        || policies
            .iter()
            .all(|(_, p)| matches!(p.classes, Classes::Fixed(_)))
    {
        help.push(
            "use a configuration with a provider that meets the role's requirements".to_owned(),
        );
    }
    // Break ties in favor of a class that explains which asset path it rejects.
    let closest = fitting.iter().min_by_key(|r| {
        (
            r.features.len(),
            !r.features
                .iter()
                .any(|(f, _)| matches!(f, Feature::AssetPath { .. })),
        )
    });
    let (at, label) = closest.and_then(|r| r.features.first()).map_or_else(
        || (sandbox.at().token("needs"), Some(misfit::stated(needs))),
        |(feature, _)| feature.at(sandbox, companions),
    );
    let mut why = Vec::new();
    if rejected.is_empty() {
        why.push("no class is offered".to_owned());
    }
    for r in rejected {
        let missing: Vec<String> = (r.unmet.iter().map(|n| n.offered(needs)))
            .chain(r.features.into_iter().map(|(_, reason)| reason))
            .collect();
        why.push(format!("{}: {}", r.candidate.name(), missing.join(", ")));
    }
    ParseError {
        at: At {
            ir: at,
            source: None,
        },
        message: format!("role `{}` fits no class of sandbox", sandbox.name),
        label,
        why,
        help,
    }
}

fn change_features(fitting: &[&Rejected<'_>]) -> Vec<String> {
    let mut help = Vec::new();
    // Suggest dropping a feature only if that alone would let the role fit.
    let most = fitting
        .iter()
        .filter_map(|r| match r.features.as_slice() {
            [(Feature::Companions(limit), _)] => Some(*limit),
            _ => None,
        })
        .max();
    if let Some(most) = most {
        help.push(if most == 0 {
            "declare no companions".to_owned()
        } else {
            format!("declare at most {}", words::counted(most, "companion"))
        });
    }
    if fitting.iter().any(|r| {
        r.features
            .iter()
            .all(|(f, _)| matches!(f, Feature::Assets | Feature::AssetPath { .. }))
    }) {
        help.push("declare no assets".to_owned());
    }
    help
}

/// Advice to give GPUs to each provider whose settings can, and whose classes offer none, for a
/// role that needs one.
fn add_gpus(
    sandbox: &Sandbox,
    rejected: &[Rejected<'_>],
    policies: &[(&Name, Policy)],
) -> Vec<String> {
    if sandbox.needs.gpu.is_none() {
        return Vec::new();
    }
    let gpuless = |provider: &Name| {
        (rejected.iter())
            .filter(|r| r.candidate.provider == provider)
            .all(|r| (r.unmet.iter()).any(|need| matches!(need, misfit::Need::Gpu(None))))
    };
    (policies.iter())
        .filter_map(|(name, policy)| Some((name, policy.gpus?)))
        .filter(|(name, _)| gpuless(name))
        .map(|(name, advice)| advice(name))
        .collect()
}

fn add_class(sandbox: &Sandbox, companions: usize, policies: &[(&Name, Policy)]) -> Option<String> {
    let names: Vec<_> = policies
        .iter()
        .filter(|(_, p)| {
            matches!(p.classes, Classes::Configurable(can) if can(sandbox, companions))
                && p.holds_companions(sandbox.needs.resources(), companions)
                && p.asset_path
                    .is_none_or(|check| sandbox.assets.iter().all(|a| check(&a.path).is_ok()))
        })
        .map(|(name, _)| format!("`{name}`"))
        .collect();
    if names.is_empty() {
        return None;
    }
    let where_to = if names.len() == policies.len() {
        String::new()
    } else {
        format!(" on {}", names.join(" or "))
    };
    let mut features = Vec::new();
    if companions > 0 {
        features.push(words::counted(companions, "companion"));
    }
    if !sandbox.assets.is_empty() {
        features.push("the role's assets".to_owned());
    }
    let holding = if features.is_empty() {
        String::new()
    } else {
        format!(" that holds {}", features.join(" and "))
    };
    Some(format!(
        "add a class{where_to}{holding} with {}",
        misfit::wanted(&sandbox.needs)
    ))
}
