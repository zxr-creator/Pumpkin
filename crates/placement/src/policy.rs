use std::collections::BTreeSet;
use std::num::NonZeroU64;

use schema::ir::{AssetPath, CpuFlag, Gpu, Name};
use schema::workflow::{Offers, Resources, Sandbox};

/// How a provider can satisfy a role that fits none of its classes.
#[derive(Clone, Copy)]
pub enum Classes {
    /// Advice for increasing the host's CPU or memory.
    Fixed(&'static str),
    /// Checks whether the operator can add a class for this role and companion count.
    Configurable(fn(&Sandbox, usize) -> bool),
}

/// A provider's companion capacity and the explanation used when a request exceeds it.
#[derive(Clone, Copy)]
pub struct CompanionLimit {
    pub capacity: fn(Resources) -> usize,
    pub explain: fn(Resources, usize) -> String,
}

impl CompanionLimit {
    pub(crate) fn exceeded(self, resources: Resources, declared: usize) -> Option<usize> {
        let held = (self.capacity)(resources);
        (declared > held).then_some(held)
    }
}

type AssetCheck = fn(&AssetPath) -> Result<(), String>;

/// Provider-wide restrictions in addition to each class's offers.
#[derive(Clone, Copy)]
pub struct Policy {
    pub classes: Classes,
    pub companions: Option<CompanionLimit>,
    pub asset_path: Option<AssetCheck>,
    /// Advice, given the provider's name, for offering GPUs on a provider that offers none until
    /// its settings list them, for a role that needs one.
    pub gpus: Option<fn(&Name) -> String>,
}

impl Policy {
    pub(crate) fn holds_companions(self, resources: Resources, declared: usize) -> bool {
        declared == 0
            || self
                .companions
                .is_none_or(|limit| limit.exceeded(resources, declared).is_none())
    }
}

/// The host properties known before the provider measures its capacity. A host states no CPU
/// model. Each of its classes offers the GPUs that its settings give it, if any.
pub struct Host {
    pub policy: Policy,
    pub companions: bool,
    pub assets: bool,
}

impl Host {
    /// What a class of the host offers, with `gpu` its GPUs, if any.
    pub fn offers(
        &self,
        cpu_millis: NonZeroU64,
        memory_bytes: NonZeroU64,
        cpu_features: BTreeSet<CpuFlag>,
        gpu: Option<Gpu>,
    ) -> Offers {
        Offers {
            cpu_millis,
            memory_bytes,
            gpu,
            cpu_features,
            cpu_model: None,
            companions: self.companions,
            assets: self.assets,
        }
    }
}
