use super::{Part, Row};

pub(in crate::cli) const CONFIG: &[Part] = &[
    Part {
        text: "\
The default configuration file is $HOME/.config/pumpkin/pumpkin.toml. Use
--config to select another file for `pumpkin check` or `pumpkin run`.
The tables below list the accepted keys. For local containerd runs, use
[buildkit] and [containerd] with one containerd provider. For local Docker
runs, use one docker provider alone, without [buildkit]. For remote providers
(ec2, modal), use [buildkit] with [registries.<name>],
[providers.<name>.<kind>], and [gateway] when needed. For controller runs, use
[controllers.<name>]. All forms accept [upstreams.<name>].

Example, of a machine whose runs go to EC2 and Modal:

    [buildkit]
    host = \"unix:///run/buildkit/buildkitd.sock\"

    [registries.aws]
    address = \"123456789012.dkr.ecr.us-west-1.amazonaws.com\"
    credential_helper = \"ecr-login\"

    [providers.aws.ec2]
    region = \"us-west-1\"

    [providers.aws.ec2.images]
    registry = \"aws\"
    roles = \"pumpkin/roles\"
    sandboxd = \"pumpkin/sandboxd\"

    [providers.aws.ec2.timer]
    group = \"pumpkin\"
    role_arn = \"arn:aws:iam::123456789012:role/pumpkin-timer\"

    [providers.aws.ec2.classes.cpu]
    template = \"lt-0123456789abcdef0\"
    version = 1
    vcpus = 8
    memory_mib = 16384
    cpu_features = [\"avx2\"]

    [providers.gpus.modal]
    profile = \"pumpkin\"
    dials_from = \"203.0.113.7\"

    [providers.gpus.modal.images]
    registry = \"aws\"
    repository = \"pumpkin/roles\"
    secret = \"pumpkin-registry\"

    [providers.gpus.modal.classes.a100]
    gpu = \"A100-80GB\"
    gpu_model = \"NVIDIA A100-SXM4-80GB\"
    cpu_millis = 8000
    memory_bytes = 68719476736
    startup_seconds = 1800

    [gateway]
    private = \"172.31.0.10:7433\"

    [upstreams.gateway]
    url = \"https://gateway.example/v1\"
    key_file = \"gateway-key\"

    [[upstreams.gateway.models]]
    name = \"model-a\"
    upstream_name = \"provider/model-a\"
    usd_per_mtok = { input = 1.25, cached = 0.125, output = 10 }

Example, of a machine whose runs use its own containerd and two of its GPUs:

    [buildkit]
    host = \"unix:///run/buildkit/buildkitd.sock\"

    [containerd]

    [providers.local.containerd.gpus]
    model = \"NVIDIA H200 NVL\"
    devices = [\"0\", \"1\"]

    [providers.local.containerd.roles.trainer]
    network = \"/run/netns/trainer\"
    shm_bytes = 17179869184

    [[providers.local.containerd.roles.trainer.mounts]]
    source = \"/srv/checkpoints\"
    destination = \"/checkpoints\"

    [upstreams.claude]
    url = \"https://api.anthropic.com/v1\"
    key_file = \"claude-token\"
    auth = \"oauth\"

    [[upstreams.claude.models]]
    name = \"claude-opus-5-5\"
    upstream_name = \"claude-opus-5-5\"

Example, of a machine whose runs use its own Docker daemon and one of its GPUs:

    [providers.local.docker]
    prefix = \"cq-pk-\"

    [providers.local.docker.gpus]
    model = \"NVIDIA H200 NVL\"
    devices = [\"7\"]

    [providers.local.docker.roles.trainer]
    network = \"bridge\"
    shm_bytes = 17179869184

    [[providers.local.docker.roles.trainer.mounts]]
    source = \"/srv/checkpoints\"
    destination = \"/checkpoints\"
    read_only = false

Example, of a machine whose runs go to the person's controllers, one with Modal:

    [controllers.alice]
    region = \"us-west-1\"

    [controllers.alice.modal]
    profile = \"pumpkin\"

    [controllers.alice.modal.classes.a100]
    gpu = \"A100-80GB\"
    gpu_model = \"NVIDIA A100-SXM4-80GB\"
    cpu_millis = 8000
    memory_bytes = 68719476736
    startup_seconds = 1800

    [controllers.lab]
    address = \"lab.example.org:2222\"

[buildkit] is a standalone BuildKit daemon reached through `buildctl`,
required for both local containerd and remote (`ec2`, `modal`) providers:",
        rows: &[Row {
            literal: "host",
            about: "Daemon address: `unix://<absolute-path>` such as \
                    `unix:///run/buildkit/buildkitd.sock`, or `tcp://<host>:<port>`.",
            keys: &[],
        }],
    },
    Part {
        text: "[containerd] is the machine's containerd daemon, used for local `containerd` \
               sandboxes alone:",
        rows: &[
            Row {
                literal: "socket",
                about: "Optional absolute path to the containerd Unix socket. Defaults to \
                        `/run/containerd/containerd.sock`.",
                keys: &[],
            },
            Row {
                literal: "namespace",
                about: "Optional containerd namespace shared with BuildKit's containerd worker. \
                        Defaults to `pumpkin`.",
                keys: &[],
            },
        ],
    },
    Part {
        text: "[registries.<name>] is an OCI registry used with [buildkit] for remote providers:",
        rows: &[
            Row {
                literal: "address",
                about: "Registry host or host:port without a scheme, such as `ghcr.io` or an ECR \
                        endpoint.",
                keys: &[],
            },
            Row {
                literal: "credential_helper",
                about: "Optional suffix of `docker-credential-<name>` on PATH, such as `ecr-login`.",
                keys: &[],
            },
            Row {
                literal: "cache",
                about: "Optional repository for shared build-context images.",
                keys: &[],
            },
        ],
    },
    Part {
        text: "[providers.<name>.<kind>] is a provider that the machine's runs may place roles \
               on. <name> names it, and <kind> is its kind. A leased runner has its class's startup \
               to be frozen and collected once its lease ends. The provider's table holds the \
               kind's settings:",
        rows: &[
            Row {
                literal: "containerd",
                about: "Sandboxes on the daemon of [containerd]. Requires [buildkit] and \
                        [containerd] (refuses [registries]), and must be the only provider. Its \
                        class `container` offers the machine's online CPUs and its memory, the \
                        CPU flags that /proc/cpuinfo lists for every CPU, no CPU model, and no \
                        GPU. A sandbox reaches only its loopback and holds no host directory. \
                        Its settings are optional:",
                keys: &[
                    (
                        "gpus",
                        "The machine's NVIDIA GPUs that the provider may hand out. `model` is \
                         their model, as nvidia-smi names it, such as \"NVIDIA H200 NVL\". \
                         `devices` lists them by index or UUID, as `nvidia-smi --list-gpus` \
                         does, such as [\"0\", \"1\"]. `hook` is the absolute path of the NVIDIA \
                         Container Toolkit's nvidia-container-runtime-hook, \
                         /usr/bin/nvidia-container-runtime-hook by default. With `gpus`, the \
                         provider also offers `container-gpu-<n>`, with n of the GPUs, for each n \
                         up to the number of devices. Each sandbox of a role that needs GPUs gets \
                         as many devices as it needs, which no other sandbox of this machine's \
                         runs holds until it is deleted. The hook gives the sandbox the devices \
                         and the driver's CUDA libraries and nvidia-smi.",
                    ),
                    (
                        "roles",
                        "What each role's sandboxes get of the host, by the role's name, which the \
                         workflow must have. `mounts` lists host paths that they hold, each a \
                         table of absolute paths `source` and `destination`, read-only unless \
                         `read_only = false`. A destination is outside /pumpkin, /.pumpkin, \
                         /proc, /sys and /dev, and apart from the role's assets. `network` is the \
                         absolute path of a network namespace that the operator made, such as \
                         /run/netns/agent, which the sandboxes join in place of one with only a \
                         loopback. They then reach what it reaches, and share its loopback, so \
                         give each role a namespace of its own, and one only a single sandbox \
                         uses at once. `shm_bytes` sizes /dev/shm, 67108864 (64 MiB) by \
                         default; its pages count against the sandbox's memory.",
                    ),
                ],
            },
            Row {
                literal: "docker",
                about: "Sandboxes as containers of the local Docker daemon, which the provider \
                        makes, lists and deletes with `docker` from PATH as this user. Docker's \
                        own BuildKit (`docker buildx build`, with the `docker` driver) builds the \
                        images into Docker's image store. Refuses [buildkit], [containerd] and \
                        [registries], and must be the only provider. Its classes are those of \
                        containerd, as are the cores and GPUs that each run reserves. A sandbox \
                        runs as the role's user, without capabilities or new privileges, under \
                        Docker's default seccomp profile, with the role's CPU, memory and PID \
                        limits, reaches only its loopback (`--network none`), and holds no host \
                        directory. Its settings are optional:",
                keys: &[
                    (
                        "prefix",
                        "What each container's name starts with, before the run's id and the \
                         sandbox's name: `pumpkin-` by default.",
                    ),
                    (
                        "gpus",
                        "As containerd's, without `hook`: Docker's `--gpus` gives each sandbox its \
                         devices, through the NVIDIA Container Toolkit.",
                    ),
                    (
                        "roles",
                        "As containerd's, but `network` names a Docker network, such as `bridge`, \
                         which the role's sandboxes join in place of one with only a loopback, \
                         each with a loopback of its own. They then reach what it reaches, the \
                         Internet and the DNS that Docker gives for `bridge`.",
                    ),
                ],
            },
            Row {
                literal: "ec2",
                about: "Sandboxes on EC2 instances of their own, in the envelope that its \
                        settings name. Requires [buildkit], which exports images to the configured \
                        registry for instances to pull. Instances dial the private address of \
                        [gateway]. The provider runs AWS CLI v2 as `aws` from PATH with the \
                        credentials `aws` finds, such as the instance's role. Its settings:",
                keys: &[
                    (
                        "region",
                        "The envelope's AWS region, which every call names.",
                    ),
                    (
                        "classes",
                        "Sandbox classes, by name. `template` and `version` select the launch \
                         template and version used by the class's instances. `vcpus` and \
                         `memory_mib` give the instance's CPU count and memory in MiB. The class \
                         offers all its CPUs and reserves some memory for the instance. \
                         `cpu_features` are its CPU's flags, and `cpu_model` is its CPU's model, \
                         as /proc/cpuinfo names them. Without `cpu_features`, the class states no \
                         flag. Without `cpu_model`, it states no model. A class that states a \
                         model is offered only to roles that need it. `usd_per_hour` is what an \
                         instance costs an hour. With it, `ls` and a run's summary price the \
                         class's sandboxes. `startup_seconds` is the most seconds that an \
                         instance's start may take, its images' pulls included. Without it, the \
                         start may take 1740 seconds.",
                    ),
                    (
                        "images",
                        "Where the envelope's images live: `registry` names `[registries.<name>]`, \
                         `roles` holds role images, and `sandboxd` holds sandboxd images.",
                    ),
                    (
                        "timer",
                        "The sandboxes' timer, which terminates each instance at its run's hard \
                         end. `group` is its EventBridge Scheduler schedule group. `role_arn` is \
                         the ARN of the role that its schedules terminate instances with.",
                    ),
                ],
            },
            Row {
                literal: "modal",
                about: "Sandboxes in a Modal workspace. Requires [buildkit], which exports images \
                        to the configured OCI registry for Modal to import. Each sandbox listens \
                        behind Modal's TLS tunnel. The provider runs pumpkin-modal.py with `uv` \
                        from PATH:",
                keys: &[
                    (
                        "profile",
                        "The profile of Modal's configuration whose token reaches the workspace.",
                    ),
                    (
                        "config",
                        "The absolute path of Modal's configuration file that holds the profile. \
                         Without it, the file is ~/.modal.toml.",
                    ),
                    (
                        "dials_from",
                        "This machine's public IPv4 address. The sandboxes' tunnels take \
                         connections from it alone.",
                    ),
                    (
                        "images",
                        "Where Modal imports images from: `registry` names `[registries.<name>]`, \
                         `repository` is the repository there, and optional `secret` names a \
                         Modal secret for private registries.",
                    ),
                    (
                        "classes",
                        "Sandbox classes, by name. `cpu_millis` and `memory_bytes` are upper limits \
                         for each role. `startup_seconds` bounds sandbox startup time. A class \
                         with a GPU has `gpu`, as Modal names one, such as \"H100!\", or \
                         \"A100-80GB:2\" for two. It then has `gpu_model`, the model as nvidia-smi \
                         names it, such as \"NVIDIA H100 80GB HBM3\". A class with a GPU is \
                         offered only to roles that need its GPUs. A runner's CPU and memory \
                         limits determine how many companions it can have. With `usd_per_hour`, \
                         `ls` and the run summary show the cost of the class's sandboxes.",
                    ),
                ],
            },
        ],
    },
    Part {
        text: "[gateway] is where the gateway meets the sandboxes that dial it over a network:",
        rows: &[Row {
            literal: "private",
            about: "Required when a role is placed on EC2. Give ip:port using this machine's \
                    address on the envelope's network and a port its security group allows. If \
                    the group allows ephemeral ports, port 0 lets the kernel choose a free one.",
            keys: &[],
        }],
    },
    Part {
        text: "[upstreams.<name>] is an upstream that a workflow's model route may reach:",
        rows: &[
            Row {
                literal: "url",
                about: "The base URL of its API: the URL of the API's endpoint without the \
                        endpoint's own path, such as https://api.anthropic.com/v1 for Anthropic's \
                        Messages API. It is https, or http to a loopback IP address, such as \
                        127.0.0.1 but not localhost.",
                keys: &[],
            },
            Row {
                literal: "key_file",
                about: "The file that holds its key, below this file's directory unless the path \
                        is absolute. The route sends the key in the header that its API takes for \
                        it.",
                keys: &[],
            },
            Row {
                literal: "auth",
                about: "How the upstream takes the key. `key`, the default, is an API key. \
                        `oauth` is an OAuth access token of the Messages API's, such as a Claude \
                        subscription's, which the route sends as a bearer token with the beta \
                        `oauth-2025-04-20` in `anthropic-beta`. When the upstream refuses it with \
                        a 401, the route reads key_file again, and if it holds another token, \
                        sends the request again with it, and every later one. So renew the token \
                        by writing the new one to a file beside key_file and renaming it over \
                        key_file.",
                keys: &[],
            },
            Row {
                literal: "idle_read_timeout_seconds",
                about: "How long a read from the upstream may wait, in seconds. Defaults to 300. \
                        The request deadline still applies.",
                keys: &[],
            },
            Row {
                literal: "models",
                about: "The models it serves. Each has the `name` that a route allows and the \
                        `upstream_name` that the upstream takes for it. `usd_per_mtok` is \
                        optional. It says what the model's tokens cost in US dollars a million: \
                        `input` and `output`, and `cached` and `cache_write`, the input that the \
                        upstream read from its cache and wrote to it. Reasoning counts as output. \
                        A model without `usd_per_mtok` has no cost. Neither has a model whose \
                        responses report a kind of token that its prices lack. No model is \
                        listed twice, under one upstream or two.",
                keys: &[],
            },
        ],
    },
    Part {
        text: "\
Each entry of a workflow's model route reaches the one upstream that serves
every model it allows.

On a controller, each job reads its configuration from the controller's
settings, which deploy/aws writes, or the admin of a containerd controller. The
job sets [gateway] itself. The client sends [upstreams] and the controller's
modal.
The settings name `envelope`, the version of the envelope that wrote them.
deploy/aws's README says which versions a job takes. The admin sets
`drain = {}` (or `drain = { reason = \"...\" }`) for a cutover. Each job is then
refused as it starts, and the jobs that run go on to their ends.

[controllers.<name>] is a controller of the person's, which deploy/aws or
deploy/containerd makes. <name> is its name, as its settings' [deployment] name
it.
`run`, `wait`, `ls`, `cancel`, `view` and `reap` go to the one that
--controller names, as each one's help says. Without --controller, they go to
the configuration's one controller, and refuse if it names several. Copies of
a controller's runs' records are in <name> in the runs directory.
Each run is sent the [upstreams.<name>] tables, their keys, the controller's
modal and Modal's configuration file. They go into a directory of the run's own
in the controller's tmpfs, which the run's end removes. The job runs the
client's install with the controller's settings and modal.
The client uses ssh, ssh-keygen and git from PATH, and AWS CLI v2 for `region`.
It sends the task's files and starts its job over SSH. It uses up to four
connections for large task uploads. The first command creates a key. The
controller admits the key once its admin lists it under the person's name in
the controller's members' list. Until then, each command is refused with the
line to send the admin. The client keeps that key and the pinned host key in
$HOME/.config/pumpkin/ssh/.",
        rows: &[
            Row {
                literal: "region",
                about: "The region that deploy/aws was applied in, for a controller that \
                        deploy/aws made. The client finds it there by its tag, starts it if it \
                        is stopped, and reaches it at the address that `ssh_interface` names.",
                keys: &[],
            },
            Row {
                literal: "ssh_interface",
                about: "Which address of a controller that deploy/aws made the client reaches \
                        its sshd at, as each command reads it from EC2. `private_ip`, the \
                        default, is its private address, which a machine in the controller's VPC \
                        reaches, or one behind a VPN that translates its addresses into the \
                        VPC's. `public_ip` is the public IPv4 address that EC2 gives it at each \
                        start, which a machine reaches from an address that deploy/aws's \
                        `ssh_from` lists. A configuration that names `address` names no \
                        `ssh_interface`.",
                keys: &[],
            },
            Row {
                literal: "address",
                about: "The host and port, host:port, of a controller's sshd at a fixed \
                        address, such as the port that deploy/containerd publishes. The client \
                        never starts it. A configuration names `region` or `address`, not both.",
                keys: &[],
            },
        ],
    },
    Part {
        text: "[controllers.<name>.modal] is the Modal provider that the controller's runs may \
               place roles on, if any, on a controller that deploy/aws made. It takes the \
               settings of a provider of kind modal, but `images`, which the module's settings \
               give, and `dials_from`, which each run sets:",
        rows: &[
            Row {
                literal: "profile",
                about: "As modal's. The profile is in Modal's configuration file, ~/.modal.toml. \
                        Each run is sent that file if it is there. Its workspace is one that \
                        deploy/aws's `modal_workspaces` lists.",
                keys: &[],
            },
            Row {
                literal: "classes",
                about: "As modal's.",
                keys: &[],
            },
        ],
    },
];
