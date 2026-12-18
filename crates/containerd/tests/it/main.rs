use std::collections::BTreeMap;
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};

use containerd::proto::{
    AUTH_TYPE_CREDENTIALS, Any, AuthRequest, AuthResponse, Container, ContainerRuntime,
    CreateLeaseRequest, CreateLeaseResponse, CreateTaskRequest, DeleteLeaseRequest, Descriptor,
    ImageStore, KillRequest, Lease, Mount, OciRegistry, Platform, PrepareSnapshotRequest,
    RegistryResolver, StreamInit, TYPE_URL_AUTH_REQUEST, TYPE_URL_IMAGE_STORE,
    TYPE_URL_OCI_REGISTRY, TYPE_URL_OCI_SPEC, TYPE_URL_STREAM_INIT, UnpackConfiguration,
    WaitResponse,
};
use containerd::{
    BindMount, CPU_PERIOD_MICROS, Confinement, ContainerSpec, DEFAULT_PIDS_LIMIT,
    DEFAULT_SHM_BYTES, NetworkMode, NvidiaGpus, PUMPKIN_TMPFS_BYTES, RUNTIME, SNAPSHOTTER,
    build_oci_spec_json, chain_id, check_cgroup_v2_in, check_seccomp_in, file_stdio_uri,
};
use prost::Message as _;
use schema::ir::{AbsolutePath, Argv};
use serde_json::Value;
use test_support::TestDir;

mod transport;

fn sample_confinement(network: NetworkMode) -> Confinement {
    Confinement {
        uid: NonZeroU32::MIN.saturating_add(4241),
        gid: NonZeroU32::MIN.saturating_add(4242),
        cpu_millis: NonZeroU64::MIN.saturating_add(499),
        cpuset: Some("0-1".to_owned()),
        memory_bytes: NonZeroU64::MIN.saturating_add((256 << 20) - 1),
        pids_limit: DEFAULT_PIDS_LIMIT,
        network,
    }
}

fn sample_spec(network: NetworkMode) -> ContainerSpec {
    let Ok(argv) = Argv::try_from(vec![
        "/.pumpkin/sandboxd".to_owned(),
        "/.pumpkin/gateway/s".to_owned(),
    ]) else {
        unreachable!("literal test argv is valid");
    };
    ContainerSpec {
        confinement: sample_confinement(network),
        argv,
        cwd: AbsolutePath::root(),
        env: vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_owned()],
        mounts: vec![
            BindMount {
                source: AbsolutePath::from_static("/opt/pumpkin/sandboxd"),
                destination: AbsolutePath::from_static("/.pumpkin/sandboxd"),
                read_only: true,
            },
            BindMount {
                source: AbsolutePath::from_static("/run/pumpkin/gw"),
                destination: AbsolutePath::from_static("/.pumpkin/gateway"),
                read_only: false,
            },
        ],
        cgroups_path: Some("/pumpkin/test-1".to_owned()),
        hostname: Some("sandbox-1".to_owned()),
        gpus: None,
        shm_bytes: None,
    }
}

#[test]
fn chain_id_matches_oci_spec_vectors() {
    assert_eq!(chain_id::<&str>(&[]), "");

    let layer_a = "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b";
    let layer_b = "sha256:d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35";
    let layer_c = "sha256:4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce";

    assert_eq!(chain_id(&[layer_a]), layer_a);

    // Reference: sha256(layer_a + " " + layer_b)
    let ab = chain_id(&[layer_a, layer_b]);
    assert_eq!(
        ab,
        "sha256:53e60bc18399d11a8953c224619cd6147f2f8ef1233acf2818575ba1a17f7ca2"
    );

    // Reference: sha256(ab + " " + layer_c)
    let abc = chain_id(&[layer_a, layer_b, layer_c]);
    assert_eq!(abc, chain_id(&[ab.as_str(), layer_c]));
    assert_eq!(
        abc,
        "sha256:2c39000a5bc99e4311f3dc333b5a0173692f6a77d9de0847a087ad7e09edf5f8"
    );
}

#[test]
fn oci_spec_enforces_process_and_cgroup_limits() {
    let bytes = build_oci_spec_json(&sample_spec(NetworkMode::None)).unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(json["ociVersion"], "1.0.2");
    assert_eq!(json["root"]["path"], "rootfs");
    assert_eq!(json["root"]["readonly"], false);
    assert_eq!(json["hostname"], "sandbox-1");

    let proc = &json["process"];
    assert_eq!(proc["terminal"], false);
    assert_eq!(proc["user"]["uid"], 4242);
    assert_eq!(proc["user"]["gid"], 4243);
    assert_eq!(proc["user"]["additionalGids"], Value::Array(vec![]));
    assert_eq!(proc["noNewPrivileges"], true);
    assert_eq!(proc["cwd"], "/");
    assert_eq!(
        proc["args"],
        serde_json::json!(["/.pumpkin/sandboxd", "/.pumpkin/gateway/s"])
    );

    for set in [
        "bounding",
        "effective",
        "inheritable",
        "permitted",
        "ambient",
    ] {
        assert_eq!(
            proc["capabilities"][set],
            Value::Array(vec![]),
            "capability set {set} must be empty"
        );
    }

    assert_eq!(
        proc["rlimits"],
        serde_json::json!([{ "type": "RLIMIT_CORE", "hard": 0, "soft": 0 }])
    );

    let linux = &json["linux"];
    assert_eq!(linux["cgroupsPath"], "/pumpkin/test-1");
    assert_eq!(linux["resources"]["cpu"]["quota"], 50_000);
    assert_eq!(linux["resources"]["cpu"]["period"], CPU_PERIOD_MICROS);
    assert_eq!(linux["resources"]["cpu"]["cpus"], "0-1");
    assert_eq!(linux["resources"]["memory"]["limit"], 256 << 20);
    assert_eq!(linux["resources"]["memory"]["swap"], 256 << 20);
    assert_eq!(linux["resources"]["pids"]["limit"], 4096);
    assert_eq!(
        linux["resources"]["devices"],
        serde_json::json!([{ "allow": false, "access": "rwm" }])
    );
}

#[test]
fn oci_spec_configures_mounts_and_paths() {
    let bytes = build_oci_spec_json(&sample_spec(NetworkMode::None)).unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    let mounts = json["mounts"].as_array().unwrap();
    let mount_by_dest = |dest: &str| {
        mounts
            .iter()
            .find(|m| m["destination"] == dest)
            .unwrap_or_else(|| panic!("missing mount at {dest}"))
    };

    for std_dest in [
        "/proc",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/sys",
        "/sys/fs/cgroup",
    ] {
        let _ = mount_by_dest(std_dest);
    }

    let pumpkin = mount_by_dest("/pumpkin");
    assert_eq!(pumpkin["type"], "tmpfs");
    let pumpkin_opts: Vec<&str> = pumpkin["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(pumpkin_opts.contains(&"exec"));
    assert!(pumpkin_opts.contains(&"uid=4242"));
    assert!(pumpkin_opts.contains(&"gid=4243"));
    assert!(pumpkin_opts.contains(&"mode=0755"));
    assert!(pumpkin_opts.contains(&format!("size={PUMPKIN_TMPFS_BYTES}").as_str()));

    let tmp = mount_by_dest("/tmp");
    assert_eq!(tmp["type"], "tmpfs");
    let tmp_opts: Vec<&str> = tmp["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(tmp_opts.contains(&"ro"));
    assert!(tmp_opts.contains(&"noexec"));

    let sandboxd = mount_by_dest("/.pumpkin/sandboxd");
    assert_eq!(sandboxd["type"], "bind");
    assert_eq!(sandboxd["source"], "/opt/pumpkin/sandboxd");
    assert_eq!(sandboxd["options"], serde_json::json!(["rbind", "ro"]));

    let gateway = mount_by_dest("/.pumpkin/gateway");
    assert_eq!(gateway["type"], "bind");
    assert_eq!(gateway["source"], "/run/pumpkin/gw");
    assert_eq!(gateway["options"], serde_json::json!(["rbind", "rw"]));

    let linux = &json["linux"];
    assert!(linux["maskedPaths"].as_array().unwrap().len() >= 12);
    assert_eq!(
        linux["readonlyPaths"],
        serde_json::json!([
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ])
    );
}

#[test]
fn oci_spec_network_namespace_modes() {
    let private_bytes = build_oci_spec_json(&sample_spec(NetworkMode::None)).unwrap();
    let private_json: Value = serde_json::from_slice(&private_bytes).unwrap();
    let private_ns = private_json["linux"]["namespaces"].as_array().unwrap();
    let ns_types: Vec<&str> = private_ns
        .iter()
        .map(|ns| ns["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        ns_types,
        vec!["pid", "ipc", "uts", "mount", "cgroup", "network"]
    );
    let private_net = private_ns
        .iter()
        .find(|ns| ns["type"] == "network")
        .unwrap();
    assert!(private_net.get("path").is_none());

    let joined_path = AbsolutePath::from_static("/var/run/netns/pumpkin-ec2");
    let joined_bytes =
        build_oci_spec_json(&sample_spec(NetworkMode::Namespace(joined_path))).unwrap();
    let joined_json: Value = serde_json::from_slice(&joined_bytes).unwrap();
    let joined_net = joined_json["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ns| ns["type"] == "network")
        .unwrap();
    assert_eq!(joined_net["path"], "/var/run/netns/pumpkin-ec2");
}

#[test]
fn seccomp_profile_matches_containerd_defaults() {
    let bytes = build_oci_spec_json(&sample_spec(NetworkMode::None)).unwrap();
    let spec: Value = serde_json::from_slice(&bytes).unwrap();
    let json = &spec["linux"]["seccomp"];

    assert_eq!(json["defaultAction"], "SCMP_ACT_ERRNO");
    assert_eq!(
        json["architectures"],
        serde_json::json!(["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"])
    );

    let rules = json["syscalls"].as_array().unwrap();
    let base_names: Vec<&str> = rules[0]["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected in [
        "read",
        "write",
        "execve",
        "arch_prctl",
        "modify_ldt",
        "ptrace",
    ] {
        assert!(base_names.contains(&expected), "missing syscall {expected}");
    }
    for forbidden in ["mount", "bpf", "kexec_load", "reboot", "unshare", "setns"] {
        assert!(
            !base_names.contains(&forbidden),
            "privileged syscall {forbidden} must not be in default allowlist"
        );
    }

    let socket_rules: Vec<&Value> = rules
        .iter()
        .filter(|r| r["names"] == serde_json::json!(["socket"]))
        .collect();
    assert_eq!(socket_rules.len(), 7);
    assert_eq!(socket_rules[0]["args"][0]["op"], "SCMP_CMP_LT");
    assert_eq!(socket_rules[0]["args"][0]["value"], 38);
    let eq_domains: Vec<u64> = socket_rules[1..]
        .iter()
        .map(|r| r["args"][0]["value"].as_u64().unwrap())
        .collect();
    assert_eq!(eq_domains, vec![39, 41, 42, 43, 44, 45]);

    let clone_rule = rules
        .iter()
        .find(|r| r["names"] == serde_json::json!(["clone"]))
        .unwrap();
    assert_eq!(clone_rule["action"], "SCMP_ACT_ALLOW");
    assert_eq!(clone_rule["args"][0]["op"], "SCMP_CMP_MASKED_EQ");
    assert_eq!(clone_rule["args"][0]["value"], 0x7e02_0000_u64);
    assert_eq!(clone_rule["args"][0]["valueTwo"], 0);

    let deny_clone3 = rules
        .iter()
        .find(|r| r["names"] == serde_json::json!(["clone3"]))
        .unwrap();
    assert_eq!(deny_clone3["action"], "SCMP_ACT_ERRNO");
    assert_eq!(deny_clone3["errnoRet"], 38);
}

/// The spec of a sandbox with two GPUs, whose image's environment names every GPU, as NVIDIA's
/// CUDA images do.
fn gpu_spec() -> ContainerSpec {
    let mut spec = sample_spec(NetworkMode::None);
    spec.env.extend([
        "NVIDIA_VISIBLE_DEVICES=all".to_owned(),
        "NVIDIA_DRIVER_CAPABILITIES=all".to_owned(),
        "NVIDIA_REQUIRE_CUDA=cuda>=12.4".to_owned(),
    ]);
    spec.gpus = Some(NvidiaGpus {
        hook: AbsolutePath::from_static("/usr/bin/nvidia-container-runtime-hook"),
        devices: vec!["3".to_owned(), "GPU-8b6f2a1e".to_owned()],
    });
    spec
}

#[test]
fn oci_spec_runs_the_nvidia_hook_for_gpus() {
    let json: Value = serde_json::from_slice(&build_oci_spec_json(&gpu_spec()).unwrap()).unwrap();
    assert_eq!(
        json["hooks"],
        serde_json::json!({ "prestart": [{
            "path": "/usr/bin/nvidia-container-runtime-hook",
            "args": ["nvidia-container-runtime-hook", "prestart"],
        }] })
    );
    assert_eq!(
        json["process"]["env"],
        serde_json::json!([
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "NVIDIA_REQUIRE_CUDA=cuda>=12.4",
            "NVIDIA_VISIBLE_DEVICES=3,GPU-8b6f2a1e",
            "NVIDIA_DRIVER_CAPABILITIES=compute,utility",
        ])
    );
    // Apart from the hook and its environment, the sandbox is confined as one without GPUs: the
    // hook, which runs as root before the container's process starts, grants the devices.
    let mut plain = gpu_spec();
    plain.gpus = None;
    let mut plain: Value = serde_json::from_slice(&build_oci_spec_json(&plain).unwrap()).unwrap();
    assert!(
        plain.get("hooks").is_none(),
        "a spec without GPUs runs no hook"
    );
    plain["hooks"] = json["hooks"].clone();
    plain["process"]["env"] = json["process"]["env"].clone();
    assert_eq!(plain, json);
}

#[test]
fn oci_spec_refuses_an_unlisted_gpu() {
    for devices in [vec![], vec!["0,1".to_owned()], vec![String::new()]] {
        let mut spec = gpu_spec();
        spec.gpus.as_mut().unwrap().devices = devices;
        let error = build_oci_spec_json(&spec).unwrap_err();
        assert!(error.contains("NVIDIA_VISIBLE_DEVICES"), "{error}");
    }
}

#[test]
fn oci_spec_sizes_dev_shm() {
    let shm_options = |spec: &ContainerSpec| {
        let json: Value = serde_json::from_slice(&build_oci_spec_json(spec).unwrap()).unwrap();
        let mounts = json["mounts"].as_array().unwrap().clone();
        let shm = mounts.into_iter().find(|m| m["destination"] == "/dev/shm");
        shm.unwrap()["options"].clone()
    };
    let mut spec = sample_spec(NetworkMode::None);
    assert_eq!(
        shm_options(&spec),
        serde_json::json!(["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"])
    );
    assert_eq!(DEFAULT_SHM_BYTES, 64 << 20);
    spec.shm_bytes = NonZeroU64::new(16 << 30);
    assert_eq!(
        shm_options(&spec),
        serde_json::json!(["nosuid", "noexec", "nodev", "mode=1777", "size=17179869184"])
    );
}

#[test]
fn oci_spec_without_settings_is_unchanged() {
    use std::fmt::Write as _;

    use sha2::Digest as _;
    // The SHA-256 of the spec of a sandbox with no GPU and the default `/dev/shm`, as Pumpkin
    // wrote it before either could be set: those sandboxes' specs stay the same byte for byte.
    const BEFORE: &str = "ef5232061d44ae1093ba09effdc8458ab76977a724b0ca5f1ddae19bc5348f86";
    let bytes = build_oci_spec_json(&sample_spec(NetworkMode::None)).unwrap();
    let digest = sha2::Sha256::digest(&bytes);
    let hex = digest.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    });
    assert_eq!(hex, BEFORE);
}

#[test]
fn oci_spec_rejects_overflowing_resource_limits() {
    let mut huge_cpu = sample_spec(NetworkMode::None);
    huge_cpu.confinement.cpu_millis = NonZeroU64::MAX;
    assert!(
        build_oci_spec_json(&huge_cpu)
            .unwrap_err()
            .contains("quota")
    );

    let mut huge_mem = sample_spec(NetworkMode::None);
    huge_mem.confinement.memory_bytes = NonZeroU64::MAX;
    assert!(
        build_oci_spec_json(&huge_mem)
            .unwrap_err()
            .contains("memory")
    );
}

#[test]
fn protobuf_wire_tags_for_core_messages() {
    // Descriptor uses tags 1 (media_type), 2 (digest), 3 (size), and 5 (annotations).
    let desc = Descriptor {
        media_type: "m".to_owned(),
        digest: "d".to_owned(),
        size: 7,
        annotations: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
    };
    let encoded = desc.encode_to_vec();
    let expected: &[u8] = &[
        0x0a, 0x01, b'm', // tag 1, len-delimited
        0x12, 0x01, b'd', // tag 2, len-delimited
        0x18, 0x07, // tag 3, varint 7
        0x2a, 0x06, 0x0a, 0x01, b'k', 0x12, 0x01, b'v', // tag 5, map entry
    ];
    assert_eq!(encoded, expected);
    assert_eq!(Descriptor::decode(encoded.as_slice()).unwrap(), desc);

    // CreateTaskRequest uses tag 1 (container_id) and tag 3 (rootfs, skipping 2).
    let task_req = CreateTaskRequest {
        container_id: "c".to_owned(),
        rootfs: vec![Mount {
            r#type: "overlay".to_owned(),
            source: "overlay".to_owned(),
            target: String::new(),
            options: vec!["ro".to_owned()],
        }],
        stdin: String::new(),
        stdout: "file:///a".to_owned(),
        stderr: "file:///a".to_owned(),
        terminal: true,
        checkpoint: None,
        options: None,
        runtime_path: String::new(),
    };
    let encoded = task_req.encode_to_vec();
    assert_eq!(encoded[0], 0x0a);
    assert_eq!(encoded[3], 0x1a);
    assert_eq!(
        CreateTaskRequest::decode(encoded.as_slice()).unwrap(),
        task_req
    );

    let snap = PrepareSnapshotRequest {
        snapshotter: SNAPSHOTTER.to_owned(),
        key: "k".to_owned(),
        parent: "p".to_owned(),
        labels: BTreeMap::new(),
    };
    assert_eq!(
        PrepareSnapshotRequest::decode(snap.encode_to_vec().as_slice()).unwrap(),
        snap
    );

    let kill = KillRequest {
        container_id: "box-1".to_owned(),
        exec_id: String::new(),
        signal: 9,
        all: true,
    };
    assert_eq!(
        KillRequest::decode(kill.encode_to_vec().as_slice()).unwrap(),
        kill
    );

    let wait = WaitResponse {
        exit_status: 137,
        exited_at: None,
    };
    assert_eq!(
        WaitResponse::decode(wait.encode_to_vec().as_slice()).unwrap(),
        wait
    );
}

#[test]
fn protobuf_wire_tags_for_leases() {
    // CreateLeaseRequest uses tag 1 (id) and tag 3 (labels, skipping tag 2).
    let lease_req = CreateLeaseRequest {
        id: "l".to_owned(),
        labels: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
    };
    let encoded_lease = lease_req.encode_to_vec();
    let expected_lease: &[u8] = &[
        0x0a, 0x01, b'l', // tag 1, len-delimited
        0x1a, 0x06, 0x0a, 0x01, b'k', 0x12, 0x01, b'v', // tag 3, map entry
    ];
    assert_eq!(encoded_lease, expected_lease);
    assert_eq!(
        CreateLeaseRequest::decode(encoded_lease.as_slice()).unwrap(),
        lease_req
    );

    // CreateLeaseResponse decodes Lease.id even when server includes created_at (tag 2) and labels.
    let raw_lease_resp: &[u8] = &[
        0x0a, 0x0f, // field 1 (Lease), len 15
        0x0a, 0x03, b'l', b'-', b'1', // Lease.id (tag 1) = "l-1"
        0x12, 0x02, 0x08, 0x01, // Lease.created_at (tag 2, skipped)
        0x1a, 0x04, 0x0a, 0x00, 0x12, 0x00, // Lease.labels (tag 3, skipped)
    ];
    assert_eq!(
        CreateLeaseResponse::decode(raw_lease_resp).unwrap(),
        CreateLeaseResponse {
            lease: Some(Lease {
                id: "l-1".to_owned(),
            }),
        }
    );

    let del_lease = DeleteLeaseRequest {
        id: "l".to_owned(),
        sync: true,
    };
    assert_eq!(del_lease.encode_to_vec(), &[0x0a, 0x01, b'l', 0x10, 0x01]);
    assert_eq!(
        DeleteLeaseRequest::decode(del_lease.encode_to_vec().as_slice()).unwrap(),
        del_lease
    );
}

#[test]
fn protobuf_wire_tags_for_transfer() {
    // ImageStore uses tag 1 (name), tag 3 (platforms), and tag 10 (unpacks).
    let store = ImageStore {
        name: "img".to_owned(),
        labels: BTreeMap::new(),
        platforms: vec![Platform {
            os: "linux".to_owned(),
            architecture: "amd64".to_owned(),
            variant: String::new(),
            os_version: String::new(),
            os_features: Vec::new(),
        }],
        all_metadata: false,
        manifest_limit: 0,
        unpacks: vec![UnpackConfiguration {
            platform: None,
            snapshotter: SNAPSHOTTER.to_owned(),
        }],
    };
    let encoded = store.encode_to_vec();
    assert!(encoded.contains(&0x52));
    assert_eq!(ImageStore::decode(encoded.as_slice()).unwrap(), store);

    let any_reg = Any::pack(
        TYPE_URL_OCI_REGISTRY,
        &OciRegistry {
            reference: "ghcr.io/org/app:v1".to_owned(),
            resolver: Some(RegistryResolver {
                auth_stream: "s1".to_owned(),
                headers: BTreeMap::new(),
                host_dir: String::new(),
                default_scheme: "https".to_owned(),
                http_debug: 0,
                logs_stream: String::new(),
            }),
        },
    );
    assert_eq!(any_reg.type_url, "containerd.types.transfer.OCIRegistry");
    assert_eq!(
        OciRegistry::decode(any_reg.value.as_slice())
            .unwrap()
            .reference,
        "ghcr.io/org/app:v1"
    );
    assert_eq!(
        Any::pack(TYPE_URL_IMAGE_STORE, &store).type_url,
        "containerd.types.transfer.ImageStore"
    );
    assert_eq!(
        Any::pack(
            TYPE_URL_STREAM_INIT,
            &StreamInit {
                id: "s1".to_owned()
            }
        )
        .type_url,
        "containerd.services.streaming.v1.StreamInit"
    );
}

#[test]
fn protobuf_wire_tags_for_auth_and_containers() {
    let auth_req = AuthRequest {
        host: "ghcr.io".to_owned(),
        reference: "org/app".to_owned(),
        wwwauthenticate: vec!["Bearer realm=\"https://ghcr.io/token\"".to_owned()],
    };
    let any_auth = Any::pack(TYPE_URL_AUTH_REQUEST, &auth_req);
    assert_eq!(
        AuthRequest::decode(any_auth.value.as_slice()).unwrap(),
        auth_req
    );

    let auth_resp = AuthResponse {
        auth_type: AUTH_TYPE_CREDENTIALS,
        secret: "tok".to_owned(),
        username: "usr".to_owned(),
        expire_at: None,
    };
    assert_eq!(
        AuthResponse::decode(auth_resp.encode_to_vec().as_slice()).unwrap(),
        auth_resp
    );

    let container = Container {
        id: "box-1".to_owned(),
        labels: BTreeMap::from([("pumpkin.run".to_owned(), "r1".to_owned())]),
        image: "img".to_owned(),
        runtime: Some(ContainerRuntime {
            name: RUNTIME.to_owned(),
            options: None,
        }),
        spec: Some(Any {
            type_url: TYPE_URL_OCI_SPEC.to_owned(),
            value: b"{}".to_vec(),
        }),
        snapshotter: SNAPSHOTTER.to_owned(),
        snapshot_key: "box-1".to_owned(),
        created_at: None,
        updated_at: None,
        extensions: BTreeMap::new(),
        sandbox: String::new(),
    };
    assert_eq!(
        Container::decode(container.encode_to_vec().as_slice()).unwrap(),
        container
    );
}

#[test]
fn cgroup_v2_preflight_checks_controllers_and_swap() {
    let dir = TestDir::new();
    let root = dir.path();

    assert!(check_cgroup_v2_in(root, "0::/user.slice\n", false).is_err());

    fs::write(root.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    let user_slice = root.join("user.slice");
    fs::create_dir_all(&user_slice).unwrap();
    assert!(
        check_cgroup_v2_in(root, "0::/user.slice\n", false)
            .unwrap_err()
            .contains("memory.swap.max")
    );

    fs::write(user_slice.join("memory.swap.max"), "max\n").unwrap();
    assert!(check_cgroup_v2_in(root, "0::/user.slice\n", false).is_ok());
    assert!(
        check_cgroup_v2_in(root, "0::/user.slice\n", true)
            .unwrap_err()
            .contains("cpuset")
    );

    // Root cgroup `/` falls back to immediate child cgroups when checking `memory.swap.max`.
    fs::write(root.join("cgroup.controllers"), "cpuset cpu memory pids\n").unwrap();
    assert!(check_cgroup_v2_in(root, "0::/\n", true).is_ok());
}

#[test]
fn seccomp_preflight_checks_proc_status() {
    assert!(check_seccomp_in("Name:\tpumpkin\nSeccomp:\t0\n").is_ok());
    assert!(check_seccomp_in("Name:\tpumpkin\nSeccomp:\t2\n").is_ok());
    let missing = check_seccomp_in("Name:\tpumpkin\nPid:\t1\n").unwrap_err();
    assert!(missing.contains("CONFIG_SECCOMP"), "{missing}");
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(format!("truncated percent escape in {input}"));
            };
            let hi = char::from(b1)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit {b1} in {input}"))?;
            let lo = char::from(b2)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit {b2} in {input}"))?;
            let decoded = u8::try_from((hi << 4) | lo).map_err(|err| err.to_string())?;
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|err| err.to_string())
}

#[test]
fn file_stdio_uri_encodes_uri_unsafe_path_bytes() {
    let plain = AbsolutePath::from_static("/run/pumpkin/logs/run-1.box_0~a.log");
    assert_eq!(file_stdio_uri(&plain), format!("file://{plain}"));

    let tricky = "/tmp/dir #1/query?a=1&b=2/100% done/caf\u{00e9}\tline.log";
    let uri = file_stdio_uri(&AbsolutePath::try_from(tricky.to_owned()).unwrap());
    let encoded_path = uri.strip_prefix("file://").unwrap();
    assert!(!encoded_path.contains('#'), "unescaped `#` in {uri}");
    assert!(!encoded_path.contains('?'), "unescaped `?` in {uri}");
    assert!(!encoded_path.contains(' '), "unescaped space in {uri}");
    assert!(!encoded_path.contains('\t'), "unescaped tab in {uri}");
    assert!(encoded_path.is_ascii(), "non-ASCII byte in {uri}");
    assert_eq!(
        uri,
        "file:///tmp/dir%20%231/query%3Fa%3D1%26b%3D2/100%25%20done/caf%C3%A9%09line.log"
    );
    assert_eq!(percent_decode(encoded_path).unwrap(), tricky);
}
