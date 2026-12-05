# Node agent API

`proto/foilbird/agent/v1alpha1/` — gRPC API of the node agent (`service NodeAgent`), protobuf package
`foilbird.agent.v1alpha1`. Transport: gRPC over mutual TLS.

## Rules
- Typed operations only. No RPC or field carries a command, script, argument vector, file
  system path, binary or URL; no untyped containers; `bytes` only by allowlist.
  Enforced by `tools/check_proto.py` (acceptance test T8; `tools/test_check_proto.sh`
  also checks a negative fixture).

  The control plane's `k8s.init` (`K8sConfig.init`) is kubeadm text, but not passed on as given: the agent reads it in
  a strict YAML subset, accepts only the paths of an allowlist, each with a value of the type and rule the allowlist
  names, and `kubeadm init` gets the agent's canonical copy rendered from what was checked (JSON documents), not the
  text ([profiles/k8s-worker/README.md](../profiles/k8s-worker/README.md), "Control plane init configuration"; the
  table is `FIELDS` in `agent/src/kubeadm.rs`). Refused, among the rest: `extraArgs` other than the audit flags (and the
  kubelet's `node-ip`), `extraVolumes` other than the audit mounts, `extraEnvs`, other host paths (`certificatesDir`,
  `etcd.local.dataDir`, `patches`), an external etcd, another `imageRepository`, `skipPhases`, feature gates, and the
  kubelet's authentication, authorization and static pod settings. T8 checks field names and types; the allowlist is
  checked by the agent's unit tests.

  The first `CONTROL_PLANE` configuration of a node that has no role yet (no configuration through the API, a bridge
  boot, a configuration without `k8s`) needs the `operator` role: `ApplyConfig` from `configurer` or `controller` is
  `PERMISSION_DENIED` and an audit line, nothing is written. They may still configure a `WORKER` and change a node that
  already is a control plane: its role cannot change and `kubeadm init` runs once. On such a node, a `k8s.init` with the
  SHA-256 of the one in force (the one `GetConfig` shows) is not checked against the allowlist again, so a configuration
  accepted before the allowlist can still be changed elsewhere (NTP, registries); a changed `k8s.init` is checked in
  full.

  The allowlist and the operator boundary close `k8s.init` as a way to root on the node; they do not make a control
  plane configuration safe as a whole. Not covered: a controller (or configurer) can change registry mirrors
  (`NodeConfig.registries`) of a configured control plane; later image pulls of its components come from that mirror.
- Network locations are typed parts, never URLs: `endpoint` (`host[:port]`) + `prefix`
  (path, `[A-Za-z0-9._~/-]`, no `..`) + `ca_pem`. The scheme is fixed by the field (always
  https for `UpdateChannel`, `RegistryMirror`), so plain http, user info, query and fragment
  cannot be expressed; T8 forbids `url`/`uri` field names, and a new location field follows
  the same pattern instead of an exception in the checker.
- Every RPC has exactly one `(foilbird.agent.v1alpha1.access)` level: `READ`, `DIAG`, `OPERATE`,
  `DESTRUCTIVE`, `EMERGENCY`. The gateway publishes MCP tools by level and never
  publishes `EMERGENCY`; `tools/check_proto.py --mcp` is the reference filter (CI checks
  that no `EMERGENCY` RPC is in its output).
- `EMERGENCY`: operator only, never via MCP, and it may change state;
  EMERGENCY includes DESTRUCTIVE confirmation (if a gateway ever proxies such an RPC, human
  confirmation there is always required). Controller and reader certificates are refused
  (T12). Two RPCs:
  - `CollectDiagnostics`: the unredacted journal for an operator in an emergency — read
    only, no paths, bounded (entries and bytes, truncation reported), audited on the node;
  - `PostSecureBootUpdate`: posts a dbx update the booted image carries, by the sha256 of
    its payload (never bytes); the image checks it and the next boot applies it.
- `DIAG` (`ReadJournal`, `ReadKernelLog`) is read-only like `READ` but returns free
  text from the node. The agent redacts secrets (private keys, bootstrap tokens, JWTs,
  bearer/basic credentials, `password=`/`token=`-style values, the configured join
  token) and bounds sizes; a separate level lets the gateway decide who may see logs
  and at what rate, independently of structured state. `ListUnits` is structured and
  stays `READ`.
- Configuration: `ValidateConfig` → `ApplyConfig` with `expected_generation`; strict
  validation, no templates. Secrets (`SecretString`) are write-only; `GetConfig` returns
  their SHA-256 only.
- Updates: trust comes only from the `SHA256SUMS` signature by the release key built
  into the image — never from the channel URL or its scheme. The image's channel is the
  default; `NodeConfig.update_channel` (ApplyConfig, `DESTRUCTIVE`) may replace the
  server (https + its CA only), never the key. An unusable override fails `StageUpdate`
  rather than falling back to the image channel.
- `GetUpdateStatus.operation` (field 8, `OperatorOperation`, `OperationPhase` with `OPERATION_PHASE_UNSPECIFIED = 0`) was
  added in alpha: the running or last Rollback/RaiseMinVersion (agent/README.md, "Operator operations and dropped calls").
- API version = the protobuf package; it is part of every RPC path, so an agent and a
  client of different versions do not see each other's RPCs. The agent reports its
  version in `GetInfo.api` and in the response header `x-foilbird-api` of every response,
  errors included. An authenticated call to a path the agent does not serve is
  `Unimplemented` naming the agent's version (unauthenticated callers get the usual
  `Unauthenticated`/`PermissionDenied`). foilctl reports such a call as "API version
  mismatch: the agent speaks API X, foilctl speaks API Y"; for an agent that does not
  report its version it probes `GetInfo` under the packages of earlier releases.
- `proto/foilbird/agent/discovery.proto` — `Discovery.GetApiVersions` in the unversioned package `foilbird.agent` (ADR 0016):
  the agent's release and the API packages it serves; any client of the agent's CA may call it, whatever its role.
  `foilctl` asks it first and refuses an agent that does not serve its package before any call. Frozen: its surface is
  `discovery.fields`, checked by `tools/check_proto.py`.
- Boot confirmation is local (decision 0003): the agent confirms the boot when its health
  checks pass and re-arms the boot counter. There is no RPC to confirm a boot from outside.
- Without `/var` (not opened or refused) the agent serves diagnostics only: `GetInfo`, `GetHealth`, `ReadJournal`,
  `ReadKernelLog` and `Reboot`; every other RPC is `FAILED_PRECONDITION` after authorization. `GetHealth` names the
  cause in `var-mounted` ([disk-encryption.md](../docs/disk-encryption.md#when-no-token-opens-var-open-question)).
  Nothing is repaired automatically; the operator reboots or reinstalls the node (`docs/install.md`, "Reinstalling").

## Rendered configuration: `/run/foilbird/config/<name>`
The agent writes the applied configuration (or, if none is applied, the configuration of
the first-boot bridge kept on `/var`, `agent/README.md`) as files, one per name, mode 0600
for secrets and 0644 otherwise. Consumers read only these files.

| File | From | Format |
|---|---|---|
| `node.hostname` | `NodeConfig.hostname` | host name, one line |
| `node.network` | `NodeConfig.network.interfaces[0]` | systemd-networkd `.network`, same as the bridge. The agent also installs every interface as `/run/systemd/network/50-foil-<index>.network`; with one interface (the PoC case) both are identical |
| `k8s.join` | `NodeConfig.k8s` | kubeadm `JoinConfiguration` YAML (`kubeadm.k8s.io/v1beta4`): `discovery.bootstrapToken.{apiServerEndpoint,token,caCertHashes}`, `nodeRegistration.name` = hostname. Mode 0600. |
| `k8s.init` | `K8sConfig.init` | control plane v0 (`NodeConfig.role` = `NODE_ROLE_CONTROL_PLANE`; the join fields are for `NODE_ROLE_WORKER`): the agent's canonical copy of the operator's kubeadm `InitConfiguration` + `ClusterConfiguration` (`kubeadm.k8s.io/v1beta4`) + `KubeletConfiguration` (+ `KubeProxyConfiguration`), one JSON document each, after the allowlist (`profiles/k8s-worker/README.md`, "Control plane init configuration"). Mode 0600. |
| `k8s.ca.crt`, `k8s.ca.key` | `K8sConfig.cluster_ca_crt`, `cluster_ca_key` | the operator's cluster CA (with `init` only); the key 0600. `foil-kubeadm-init.service` copies them to `/etc/kubernetes/pki` before `kubeadm init`. `GetConfig` returns `init`, the key and the token only as SHA-256 |
| `k8s.node-labels` | `K8sConfig.node_labels` | `key=value` joined by `,`, sorted by key |
| `k8s.node-taints` | `K8sConfig.node_taints` | `key=value:Effect` joined by `,` (`NoSchedule`, `PreferNoSchedule`, `NoExecute`) |
| `generation` | | applied generation number, one line |

Outside `/run/foilbird/config` (other consumers):

| File | From | Format |
|---|---|---|
| `/run/foilbird/containerd/certs.d/<registry>/hosts.toml` | `NodeConfig.registries` | containerd hosts.toml. Without mirrors: `server` = the registry (`https://registry-1.docker.io` for `docker.io`) and `ca`. With mirrors the registry is never contacted (no silent fallback): mirrors 0..n-2 as `[host."https://<endpoint><prefix>"]` in order, the last mirror as `server`; each with `capabilities = ["pull", "resolve"]`, `override_path = true` when a prefix is set, `ca`. CA files `ca.crt`, `mirror-<n>.crt` re-encoded from the parsed certificates. The tree is replaced as a whole; absent without registries. The k8s-worker containerd `config_path` includes it |
| `/run/foilbird/hosts` | `NodeConfig.extra_host_entries` | hosts(5): localhost lines, then `<ip> <names…>`; always written. `/etc/hosts` in the image links to it |

Labels and taints are not put into `k8s.join`; the `k8s-worker` profile passes them to
kubelet itself.
