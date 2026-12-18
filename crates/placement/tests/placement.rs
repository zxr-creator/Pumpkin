#![expect(
    clippy::unwrap_used,
    reason = "a test helper fails the test that calls it"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};

use placement::{ByProvider, Placed};
use schema::ir;
use schema::workflow::{Class, Offers, ParseError, ParseErrors, Workflow};
use serde_json::{Value, json};
use test_support::workflow;
use test_support::workflows::{accompanied, asset_file, companion, holding};

type Classes = BTreeMap<ir::Name, Class>;
type Providers = BTreeMap<ir::Name, Classes>;

fn valid<T: TryFrom<String, Error = String>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap()
}

fn parse(raw: Value) -> Workflow {
    Workflow::parse(&serde_json::from_value(raw).unwrap()).unwrap()
}

fn place(raw: Value, providers: Providers) -> Result<(Placed, ByProvider<Classes>), ParseErrors> {
    placement::place(parse(raw), providers, placement::Offer::declared)
}

fn refusal(raw: Value, providers: Providers) -> ParseError {
    let errors = place(raw, providers).unwrap_err();
    assert_eq!(errors.as_slice().len(), 1, "{errors}");
    errors.as_slice()[0].clone()
}

fn trainer(fields: &Value) -> Value {
    let mut raw = workflow();
    let needs = &mut raw["roles"][1]["needs"];
    needs["cpu_millis"] = json!(2000);
    for (key, value) in fields.as_object().unwrap() {
        needs[key] = value.clone();
    }
    raw
}

const XEON: &str = "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz";

fn offered() -> Providers {
    let name = valid::<ir::Name>;
    let flags = |flags: &[&str]| flags.iter().map(|flag| valid(flag)).collect();
    let offers = |cpus: u64, memory_gib: u64| Offers {
        cpu_millis: NonZeroU64::new(cpus * 1000).unwrap(),
        memory_bytes: NonZeroU64::new(memory_gib << 30).unwrap(),
        gpu: None,
        cpu_features: flags(&["avx2", "sse4_2"]),
        cpu_model: None,
        companions: false,
        assets: false,
    };
    let h100 = |count, cpus, memory_gib| {
        let model = valid("NVIDIA H100 80GB HBM3");
        let count = NonZeroU32::new(count).unwrap();
        Offers {
            gpu: Some(ir::Gpu { count, model }),
            cpu_features: BTreeSet::new(),
            companions: true,
            ..offers(cpus, memory_gib)
        }
    };
    let class = |provider: &str, class: &str, offers, startup_seconds| {
        let declared = Class {
            offers,
            startup_seconds: NonZeroU64::new(startup_seconds).unwrap(),
            usd_per_hour: None,
        };
        (name(provider), name(class), declared)
    };
    let avx512 = flags(&["avx2", "avx512f", "sse4_2"]);
    let ice_lake = Offers {
        cpu_features: avx512.clone(),
        cpu_model: Some(valid(XEON)),
        ..offers(4, 16)
    };
    let classes = [
        class("aws", "judge", offers(8, 16), 60),
        class("aws", "agent", offers(8, 64), 30),
        class("aws", "judge_memory", offers(8, 64), 60),
        class(
            "aws",
            "judge_60",
            Offers {
                cpu_features: avx512,
                ..offers(64, 128)
            },
            60,
        ),
        class("aws", "ice_lake", ice_lake, 60),
        class("gpus", "h100", h100(1, 8, 64), 600),
        class("gpus", "h100_4", h100(4, 32, 256), 600),
    ];
    let mut offered = Providers::new();
    for (provider, class, declared) in classes {
        offered.entry(provider).or_default().insert(class, declared);
    }
    offered
}

#[test]
fn placement() {
    let h100 = |count| json!({ "count": count, "model": "NVIDIA H100 80GB HBM3" });
    for (needs, class) in [
        (
            json!({ "cpu_millis": 8000, "memory_bytes": 16_u64 << 30 }),
            "judge",
        ),
        (json!({ "cpu_millis": 8001 }), "judge_60"),
        (json!({ "memory_bytes": 32_u64 << 30 }), "agent"),
        (json!({ "cpu_features": ["avx512f"] }), "judge_60"),
        (json!({ "cpu_model": XEON }), "ice_lake"),
        (json!({ "gpu": h100(1) }), "h100"),
        (json!({ "gpu": h100(4) }), "h100_4"),
    ] {
        let (placed, _) = place(trainer(&needs), offered()).unwrap();
        let (role, _) = placed.workflow().roles().nth(1).unwrap();
        assert_eq!(placed.placement(role).class.as_str(), class, "{needs}");
    }

    let (placed, providers) = place(workflow(), offered()).unwrap();
    let used: Vec<_> = providers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(used, ["aws"]);
    let starts: Vec<_> = placed
        .workflow()
        .roles()
        .map(|(role, _)| {
            (
                placed.placement(role).class.as_str(),
                placed.startup(role).as_secs(),
            )
        })
        .collect();
    assert_eq!(starts, [("agent", 30), ("judge", 60), ("judge", 60)]);
}

#[test]
fn gpu_count_alternatives() {
    let raw = trainer(&json!({ "gpu": { "count": 2, "model": "NVIDIA H100 80GB HBM3" } }));
    let error = refusal(raw, offered());
    assert_eq!(
        error.help,
        [
            "add a class with 2 × `NVIDIA H100 80GB HBM3`, and at least 2 CPUs and 2.0 GiB",
            "change the role's `gpu` to 1 × `NVIDIA H100 80GB HBM3`, which `gpus/h100` has",
            "change the role's `gpu` to 4 × `NVIDIA H100 80GB HBM3`, which `gpus/h100_4` has",
        ]
    );
}

#[test]
fn hardware_refusals() {
    let rejected = |fields| refusal(trainer(&fields), offered());
    let cpu = rejected(json!({ "cpu_millis": 64_001 }));
    assert_eq!(
        cpu.help,
        [
            "add a class with at least 64.001 CPUs and 2.0 GiB",
            "lower the role's `cpu_millis` to 64000, which `aws/judge_60` offers",
        ]
    );
    let flags = rejected(json!({ "cpu_features": ["amx_tile", "avx512f"] }));
    assert!(
        flags
            .why
            .iter()
            .any(|why| why == "`aws/judge_60`: without `amx_tile`")
    );
    assert_eq!(
        flags.help,
        ["add a class with the CPU flags `amx_tile`, `avx512f`, and at least 2 CPUs and 2.0 GiB"]
    );
    let model = rejected(json!({ "cpu_model": "AMD EPYC 7R13 Processor" }));
    assert_eq!(
        model.help[1],
        format!("change the role's `cpu_model` to `{XEON}`, which `aws/ice_lake` states")
    );
    let both = rejected(json!({ "cpu_model": XEON, "cpu_millis": 8000 }));
    assert_eq!(
        both.help[1],
        "lower the role's `cpu_millis` to 4000, which `aws/ice_lake` offers"
    );
}

#[test]
fn no_classes_reports_each_role_in_order() {
    let errors = place(workflow(), Providers::new()).unwrap_err();
    let paths: Vec<_> = errors
        .as_slice()
        .iter()
        .map(|error| error.at.ir.to_string())
        .collect();
    assert_eq!(
        paths,
        ["/roles/0/needs", "/roles/1/needs", "/roles/2/needs"]
    );
    for error in errors.as_slice() {
        assert_eq!(error.why, ["no class is offered"]);
        assert_eq!(
            error.help,
            ["use a configuration with a provider that meets the role's requirements"]
        );
    }
}

#[test]
fn placed_companions() {
    let companions = (0..15).map(|i| companion(&format!("c{i}"), '4')).collect();
    let mut runner = accompanied(companions);
    runner["roles"][3]["needs"] = json!({
        "cpu_millis": 500, "memory_bytes": 1 << 30, "gpu": { "count": 1, "model": "NVIDIA H100 80GB HBM3" },
    });
    let (placed, _) = place(runner.clone(), offered()).unwrap();
    let (role, _) = placed.workflow().roles().nth(3).unwrap();
    assert_eq!(placed.placement(role).class.as_str(), "h100");

    let mut providers = offered();
    for class in providers.values_mut().flat_map(Classes::values_mut) {
        class.offers.companions = false;
    }
    let error = refusal(runner, providers);
    assert_eq!(
        error.at.ir.to_string(),
        "/roles/3/runtime/runner/companions"
    );
    assert_eq!(error.label.as_deref(), Some("15 companions"));
    assert_eq!(
        error.help,
        [
            "declare no companions",
            "add a class that holds 15 companions with 1 × `NVIDIA H100 80GB HBM3`, and at least 0.5 CPUs and 1.0 GiB",
        ]
    );
}

#[test]
fn placed_assets() {
    let trainer = holding("/opt/model", json!([asset_file("config.json", 'a')]));
    let error = refusal(trainer, offered());
    assert_eq!(error.at.ir.to_string(), "/roles/1/assets");
    assert_eq!(error.label.as_deref(), Some("1 asset at `/opt/model`"));
    assert_eq!(
        error.help,
        [
            "declare no assets",
            "add a class that holds the role's assets with at least 8 CPUs and 2.0 GiB",
        ]
    );

    let mut runner = accompanied(json!([companion("scheduler", '4')]));
    runner["roles"][3]["assets"] =
        json!([{"path": "/opt/a", "files": [asset_file("config.json", 'a')]}]);
    let mut providers = offered();
    let name = valid::<ir::Name>;
    let classes = providers.get_mut(&name("aws")).unwrap();
    classes.get_mut(&name("agent")).unwrap().offers.assets = true;
    classes.get_mut(&name("judge")).unwrap().offers.companions = true;
    let error = refusal(runner, providers);
    assert_eq!(
        error.at.ir.to_string(),
        "/roles/3/runtime/runner/companions"
    );
    assert_eq!(
        error.help,
        [
            "declare no companions",
            "declare no assets",
            "add a class that holds 1 companion and the role's assets with at least 8 CPUs and 2.0 GiB",
        ]
    );
}

#[test]
fn fixed_capacity() {
    let mut raw = accompanied(json!([companion("helper", '4')]));
    raw["roles"][3]["needs"] = json!({ "cpu_millis": 9000, "memory_bytes": 129_u64 << 30 });
    raw["roles"][3]["assets"] = json!([{
        "path": "/opt/model", "files": [asset_file("weights", 'a')]
    }]);
    let workflow = parse(raw);
    let mut classes = offered().remove(&valid::<ir::Name>("aws")).unwrap();
    let mut host = classes.remove(&valid::<ir::Name>("agent")).unwrap();
    host.offers.assets = true;
    host.offers.companions = true;
    host.offers.memory_bytes = NonZeroU64::new((64_u64 << 30) + 99).unwrap();
    let provider =
        |class| BTreeMap::from([(valid("fixed"), BTreeMap::from([(valid("host"), class)]))]);
    let check = |class, policy| {
        placement::place(workflow.clone(), provider(class), |classes| {
            placement::Offer { classes, policy }
        })
        .unwrap_err()
    };
    let policy = placement::Policy {
        classes: placement::Classes::Fixed("use a larger host"),
        companions: None,
        asset_path: None,
        gpus: None,
    };
    let errors = check(host.clone(), policy);
    assert_eq!(errors.as_slice().len(), 1, "{errors}");
    let error = &errors.as_slice()[0];
    assert_eq!(
        error.help,
        [
            "use a larger host",
            "lower the role's `cpu_millis` to 8000 and `memory_bytes` to 68719476736 (64.0 GiB), which `fixed/host` offers",
            "use a configuration with a provider that meets the role's requirements",
        ]
    );
    let companion_minimum = placement::Policy {
        companions: Some(placement::CompanionLimit {
            capacity: |resources| usize::from(resources.cpu_millis.get() >= 9000),
            explain: |_, _| "a companion requires 9 CPUs".to_owned(),
        }),
        ..policy
    };
    assert_eq!(
        check(host.clone(), companion_minimum).as_slice()[0].help,
        [
            "use a larger host",
            "use a configuration with a provider that meets the role's requirements",
        ]
    );
    host.offers.assets = false;
    let refused = check(host, policy);
    assert!(
        !refused.as_slice()[0]
            .help
            .iter()
            .any(|hint| hint.contains("lower") || hint.contains("larger host"))
    );
}

#[test]
fn eligible_before_size() {
    let raw = holding("/opt/model", json!([asset_file("weights", 'a')]));
    let workflow = parse(raw);
    let mut classes = offered().remove(&valid::<ir::Name>("aws")).unwrap();
    let mut small = classes.remove(&valid::<ir::Name>("judge")).unwrap();
    let mut big = classes.remove(&valid::<ir::Name>("agent")).unwrap();
    small.offers.assets = true;
    big.offers.assets = true;
    let policy = placement::Policy {
        classes: placement::Classes::Configurable(|_, _| true),
        companions: None,
        asset_path: None,
        gpus: None,
    };
    let restricted = placement::Policy {
        asset_path: Some(|_| Err("this mount is reserved".to_owned())),
        ..policy
    };
    let class = |c| BTreeMap::from([(valid("sandbox"), c)]);
    let providers = BTreeMap::from([
        (valid("small"), (class(small), restricted)),
        (valid("big"), (class(big), policy)),
    ]);
    let (placed, _) = placement::place(workflow, providers, |(classes, policy)| placement::Offer {
        classes,
        policy: *policy,
    })
    .unwrap();
    let names = placed
        .workflow()
        .roles()
        .map(|(r, _)| placed.placement(r).provider.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["big", "big", "small"]);
}

#[test]
fn build_keeps_assignments() {
    let (placed, _) = place(workflow(), offered()).unwrap();
    let mut built = workflow();
    built["roles"][0]["image"] = json!(format!("sha256:{}", "c".repeat(64)));
    let workflow = parse(built.clone());
    let after = placed
        .clone()
        .with_built_workflow(workflow.clone())
        .unwrap();
    assert_eq!(after.workflow(), &workflow);
    for (role, _) in workflow.roles() {
        assert_eq!(after.placement(role), placed.placement(role));
    }
    built["roles"][0]["needs"]["memory_bytes"] = json!(2_u64 << 30);
    assert!(placed.with_built_workflow(parse(built)).is_err());
}

#[test]
fn memory_suggestions_are_exact() {
    let needs = |bytes| refusal(trainer(&json!({ "memory_bytes": bytes })), offered());
    let more = needs((128_u64 << 30) + (1 << 20));
    assert_eq!(
        more.help,
        [
            "add a class with at least 2 CPUs and 131073.0 MiB",
            "lower the role's `memory_bytes` to 137438953472 (128.0 GiB), which `aws/judge_60` offers",
        ]
    );
}

/// A host of fixed classes, which offers GPUs only once its settings list them, and says where.
const HOST: placement::Host = placement::Host {
    policy: placement::Policy {
        classes: placement::Classes::Fixed("use a larger host"),
        companions: None,
        asset_path: None,
        gpus: Some(|provider| format!("list the GPUs of `{provider}`")),
    },
    companions: false,
    assets: false,
};

#[test]
fn host_classes_with_gpus() {
    let h200 = |count: u32| ir::Gpu {
        count: NonZeroU32::new(count).unwrap(),
        model: valid("NVIDIA H200 NVL"),
    };
    let gpuless = [(valid::<ir::Name>("container"), None)];
    let with_gpus = [
        (valid::<ir::Name>("container"), None),
        (valid("container-gpu-1"), Some(h200(1))),
        (valid("container-gpu-2"), Some(h200(2))),
    ];
    let provider = valid::<ir::Name>("local");
    let checked = |needs: &Value, classes: &[(ir::Name, Option<ir::Gpu>)]| {
        let checked = HOST.check(&parse(trainer(needs)), &provider, classes);
        checked.err().map(|errors| errors.as_slice()[0].clone())
    };
    let one = json!({ "gpu": { "count": 1, "model": "NVIDIA H200 NVL" } });
    assert!(checked(&json!({}), &gpuless).is_none());
    assert!(checked(&json!({}), &with_gpus).is_none());
    assert!(checked(&one, &with_gpus).is_none());
    let refused = checked(&one, &gpuless).unwrap();
    assert_eq!(refused.why, ["`local/container`: no GPU"]);
    assert_eq!(
        refused.help,
        [
            "list the GPUs of `local`",
            "use a configuration with a provider that meets the role's requirements",
        ]
    );
    let three = json!({ "gpu": { "count": 3, "model": "NVIDIA H200 NVL" } });
    let refused = checked(&three, &with_gpus).unwrap();
    assert_eq!(
        refused.why,
        [
            "`local/container`: no GPU",
            "`local/container-gpu-1`: 1 × `NVIDIA H200 NVL`",
            "`local/container-gpu-2`: 2 × `NVIDIA H200 NVL`",
        ]
    );
    assert!(
        !refused
            .help
            .iter()
            .any(|help| help.contains("list the GPUs"))
    );

    // Once measured, the classes place each role in the one with its GPUs.
    let offers = |gpu| Class {
        offers: HOST.offers(
            NonZeroU64::new(64_000).unwrap(),
            NonZeroU64::new(512 << 30).unwrap(),
            BTreeSet::new(),
            gpu,
        ),
        startup_seconds: NonZeroU64::new(540).unwrap(),
        usd_per_hour: None,
    };
    let classes: Classes = with_gpus
        .into_iter()
        .map(|(name, gpu)| (name, offers(gpu)))
        .collect();
    let mut raw = trainer(&one);
    raw["roles"][2]["needs"]["gpu"] = json!({ "count": 2, "model": "NVIDIA H200 NVL" });
    let (placed, _) = place(raw, BTreeMap::from([(provider, classes)])).unwrap();
    let classes: Vec<&str> = (placed.workflow().roles())
        .map(|(role, _)| placed.placement(role).class.as_str())
        .collect();
    assert_eq!(classes, ["container", "container-gpu-1", "container-gpu-2"]);
}
