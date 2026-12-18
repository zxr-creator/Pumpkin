//! Explain hardware mismatches and suggest changes that would place the role.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use schema::ir::{CpuFlag, CpuModel, Gpu, MILLIS_PER_CPU};
use schema::words;
use schema::workflow::{MemoryBytes, Needs, Resources, Sandbox};

use crate::{Classes, Facts, Rejected};

/// What a class offers in place of what the role needs.
pub(super) enum Need<'a> {
    Cpu(NonZeroU64),
    Memory(NonZeroU64),
    Gpu(Option<&'a Gpu>),
    CpuFeatures(&'a BTreeSet<CpuFlag>),
    CpuModel(Option<&'a CpuModel>),
}

pub(super) fn unmet<'a>(needs: &Needs, facts: Facts<'a>) -> Vec<Need<'a>> {
    let (measured, gpu, cpu_model) = match facts {
        Facts::Declared(offers) => (Some(offers), offers.gpu.as_ref(), offers.cpu_model.as_ref()),
        Facts::Unmeasured(_, gpu) => (None, gpu, None),
    };
    let mut missing = Vec::new();
    if let Some(offers) = measured {
        if offers.cpu_millis < needs.cpu_millis {
            missing.push(Need::Cpu(offers.cpu_millis));
        }
        if offers.memory_bytes.get() < needs.memory_bytes.get() {
            missing.push(Need::Memory(offers.memory_bytes));
        }
    }
    if needs.gpu.as_ref() != gpu {
        missing.push(Need::Gpu(gpu));
    }
    if let Some(offers) = measured
        && !needs.cpu_features.is_subset(&offers.cpu_features)
    {
        missing.push(Need::CpuFeatures(&offers.cpu_features));
    }
    if needs.cpu_model.as_ref() != cpu_model {
        missing.push(Need::CpuModel(cpu_model));
    }
    missing
}

impl Need<'_> {
    pub(super) fn offered(&self, needs: &Needs) -> String {
        match self {
            Self::Cpu(cpu) => cpus(*cpu),
            Self::Memory(bytes) => words::exact_size(bytes.get()),
            Self::Gpu(None) => "no GPU".to_owned(),
            Self::Gpu(Some(gpu)) if needs.gpu.is_none() => {
                format!("{} (only for roles that need it)", gpus(gpu))
            }
            Self::Gpu(Some(gpu)) => gpus(gpu),
            Self::CpuModel(None) => "no stated CPU model".to_owned(),
            Self::CpuModel(Some(model)) if needs.cpu_model.is_none() => {
                format!("CPU `{model}` (only for roles that need it)")
            }
            Self::CpuModel(Some(model)) => format!("CPU `{model}`"),
            Self::CpuFeatures(offered) => {
                format!("without {}", flags(needs.cpu_features.difference(offered)))
            }
        }
    }
}

pub(super) fn changes(
    sandbox: &Sandbox,
    companions: usize,
    rejected: &[Rejected<'_>],
) -> Vec<String> {
    let mut changes = Vec::new();
    // For each set of fields to lower, keep the most CPU, then the most memory.
    let mut reductions = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for r in rejected {
        if !r.features.is_empty() {
            continue;
        }
        let class = r.candidate.name();
        let (cpu, memory) = match r.unmet.as_slice() {
            [Need::Cpu(cpu)] => (Some(*cpu), None),
            [Need::Memory(bytes)] => (None, Some(*bytes)),
            [Need::Cpu(cpu), Need::Memory(bytes)] => (Some(*cpu), Some(*bytes)),
            // The class holds the role's companions, and another GPU or CPU model leaves the
            // role's resources as they are.
            other => {
                if let Some((hardware, change)) = alternative(&sandbox.needs, other, &class)
                    && seen.insert(hardware)
                {
                    changes.push(change);
                }
                continue;
            }
        };
        if let Classes::Fixed(change) = r.candidate.policy.classes
            && !changes.iter().any(|c| c == change)
        {
            changes.push(change.to_owned());
        }
        let Some((adjusted, fields)) = reduction(sandbox.needs.resources(), cpu, memory) else {
            continue;
        };
        // A smaller request can leave too few resources for the role's companions.
        if !r.candidate.policy.holds_companions(adjusted, companions) {
            continue;
        }
        let size = (adjusted.cpu_millis, adjusted.memory_bytes.get());
        let category = (memory.is_some(), cpu.is_none());
        if reductions
            .get(&category)
            .is_none_or(|(most, _)| *most < size)
        {
            let message = format!("lower the role's {fields}, which {class} offers");
            reductions.insert(category, (size, message));
        }
    }
    changes.extend(reductions.into_values().map(|(_, help)| help));
    changes
}

/// Suggest a different GPU or CPU model only if the role already asks for one.
fn alternative(needs: &Needs, unmet: &[Need<'_>], class: &str) -> Option<(String, String)> {
    match unmet {
        [Need::Gpu(Some(gpu))] if needs.gpu.is_some() => {
            let hardware = gpus(gpu);
            let help = format!("change the role's `gpu` to {hardware}, which {class} has");
            Some((hardware, help))
        }
        [Need::CpuModel(Some(model))] if needs.cpu_model.is_some() => Some((
            model.to_string(),
            format!("change the role's `cpu_model` to `{model}`, which {class} states"),
        )),
        _ => None,
    }
}

fn reduction(
    resources: Resources,
    cpu: Option<NonZeroU64>,
    memory: Option<NonZeroU64>,
) -> Option<(Resources, String)> {
    let mut adjusted = resources;
    let mut fields = Vec::new();
    if let Some(cpu) = cpu {
        adjusted.cpu_millis = cpu;
        fields.push(format!("`cpu_millis` to {cpu}"));
    }
    if let Some(bytes) = memory {
        let limit = MemoryBytes::floor(bytes)?;
        adjusted.memory_bytes = limit;
        fields.push(format!(
            "`memory_bytes` to {} ({})",
            limit.get(),
            words::exact_size(limit.get())
        ));
    }
    Some((adjusted, fields.join(" and ")))
}

pub(super) fn stated(needs: &Needs) -> String {
    let Needs {
        cpu_millis,
        memory_bytes,
        gpu,
        cpu_features,
        cpu_model,
    } = needs;
    let mut stated = Vec::from([cpus(*cpu_millis), words::exact_size(memory_bytes.get())]);
    stated.extend(gpu.as_ref().map(gpus));
    if !cpu_features.is_empty() {
        stated.push(format!("the CPU flags {}", flags(cpu_features)));
    }
    stated.extend(cpu_model.as_ref().map(|model| format!("CPU `{model}`")));
    stated.join(", ")
}

pub(super) fn wanted(needs: &Needs) -> String {
    let Needs {
        cpu_millis,
        memory_bytes,
        gpu,
        cpu_features,
        cpu_model,
    } = needs;
    let mut exact: Vec<String> = gpu.iter().map(gpus).collect();
    if !cpu_features.is_empty() {
        exact.push(format!("the CPU flags {}", flags(cpu_features)));
    }
    exact.extend(cpu_model.iter().map(|model| format!("CPU `{model}`")));
    let least = format!(
        "at least {} and {}",
        cpus(*cpu_millis),
        words::exact_size(memory_bytes.get())
    );
    if exact.is_empty() {
        least
    } else {
        format!("{}, and {least}", exact.join(", "))
    }
}

fn cpus(millis: NonZeroU64) -> String {
    let (whole, thousandths) = (millis.get() / MILLIS_PER_CPU, millis.get() % MILLIS_PER_CPU);
    if thousandths == 0 {
        return words::counted(whole, "CPU");
    }
    let fraction = format!("{thousandths:03}");
    format!("{whole}.{} CPUs", fraction.trim_end_matches('0'))
}

fn gpus(gpu: &Gpu) -> String {
    let Gpu { count, model } = gpu;
    format!("{count} × `{model}`")
}

fn flags<'f>(flags: impl IntoIterator<Item = &'f CpuFlag>) -> String {
    let flags: Vec<String> = flags.into_iter().map(|flag| format!("`{flag}`")).collect();
    flags.join(", ")
}
