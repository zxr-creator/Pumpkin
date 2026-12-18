//! A machine whose runs go to its own Docker daemon: one provider of kind `docker`, alone.

use std::collections::BTreeMap;

use schema::ir::Name;

use super::{Execution, RawKind};

/// Whether `raw` names a provider of kind `docker`.
pub(super) fn named(raw: &BTreeMap<Name, RawKind>) -> bool {
    (raw.values()).any(|kind| matches!(kind, RawKind::Docker(_)))
}

/// The execution of the one provider of kind `docker` in `raw`, which must name no other provider,
/// nor any of the tables in `beside` that is given, each with whether it is.
pub(super) fn execution(
    raw: BTreeMap<Name, RawKind>,
    beside: &[(&str, bool)],
) -> Result<Execution, String> {
    let given: Vec<&str> = (beside.iter())
        .filter_map(|&(table, given)| given.then_some(table))
        .collect();
    if !given.is_empty() {
        return Err(format!(
            "it names a provider of kind `docker` beside {}: a Docker provider builds its images \
             with Docker's own BuildKit into Docker's image store, so remove {}",
            given.join(" and "),
            if given.len() == 1 { "it" } else { "them" }
        ));
    }
    let mut docker = Vec::new();
    let mut others = Vec::new();
    for (name, kind) in raw {
        match kind {
            RawKind::Docker(settings) => docker.push((name, settings)),
            RawKind::Containerd(_) | RawKind::Ec2(_) | RawKind::Modal(_) => {
                others.push(format!("`{name}`"));
            }
        }
    }
    let Some((provider, settings)) = docker.pop() else {
        return Err(
            "`[providers]` names no provider of kind `docker`: name one in \
             `[providers.<name>.docker]`"
                .to_owned(),
        );
    };
    if let Some((other, _)) = docker.first() {
        return Err(format!(
            "providers `{other}` and `{provider}` are each of kind `docker`, so each would be \
             the machine's one Docker daemon: keep one of them"
        ));
    }
    if !others.is_empty() {
        return Err(format!(
            "provider `{provider}` is of kind `docker`, beside {}: a machine that runs its \
             roles on Docker runs them there alone, so keep `{provider}` alone",
            others.join(" and ")
        ));
    }
    Ok(Execution::Docker { provider, settings })
}
