# Observability: Prometheus and Grafana

How to watch a Citadel host with a standard Prometheus + Grafana stack, and the
Citadel-specific rules that stack must respect. Design §15 says what the platform itself
shows; this guide is about getting host, container and platform signals into your own
monitoring.

## 1. What Citadel exposes

**There is no Prometheus `/metrics` endpoint.** Citadel's own signals are available as JSON
over the control-plane API, which listens only on a unix socket (`socket_path`, default
`/run/citadel/control.sock`), and in the portal.

| Source | What it carries |
|---|---|
| `GET /api/v1/tenants/{id}` (`citadel --json tenant status <slug>`) | the tenant and instance rows (`observed_state`, `restart_count`, `last_health_at`, `last_error`), `disk.used_bytes` / `disk.available_bytes`, and for a running instance a live `stats` sample (below), plus the tenant's drift entries |
| `GET /api/v1/admin/tenants` (`citadel --json tenant list`, operators only) | every tenant with its instance row and owner |
| `GET /api/v1/admin/fleet` (`citadel --json fleet`, operators only) | `tenants`, `by_version`, `failed`, `unhealthy`, `quarantined`, `egress_enabled`, `owner_orphaned`, `backups`, `top_denials`, `drift`, `audit_chain_head` (`ok`, `head_seq`, …), `anchor_age`, `pending_grants`, `breakglass_open` / `_unreviewed` / `_overdue`, `attestation_mismatches` |
| `<pb_root>/logs/<tenant>/app.log` (default `pb_root` `/srv/citadel`) | the tenant container's stdout/stderr, kept across container recreates |
| `controlplaned` stderr | the control plane's own log, `log/slog` text format |

The `stats` object is sampled on request: Docker's one-shot container stats plus the
instance's cgroup v2 files, found through `/proc/<pid>/cgroup`. Its keys are Go field names:

| Key | Meaning |
|---|---|
| `CPUPercent` | CPU use, percent of one CPU |
| `MemBytes` / `MemLimit` | working set (usage minus inactive file cache, as `docker stats`) and the limit |
| `MemMaxEvents` | `memory.events` `max`: times usage hit the limit, cumulative |
| `ReadBytes` / `WriteBytes` | `io.stat` summed over devices, cumulative |
| `MemPressureFull10` | `memory.pressure` `full avg10` |
| `CgroupOK` | whether the four counters above could be read at all |

The fleet view's `drift` list is the platform's alert feed. Each entry has `kind`,
`tenant_id`, `detail`, `repaired`, `security` and `detected_at`. Design §15 lists the kinds.

Not collected yet (design §16): request rate, latency, uptime, last request. PocketBase has
no metrics endpoint either, and the edge exposes none (see §9 below).

## 2. Recommended stack

The stack has two parts. The **collectors** always run on each Citadel host. The
**backend** stores the data, evaluates alerts and draws dashboards. It does not need to be
on the Citadel host, and preferably is not.

**Collectors (on each Citadel host)**

| Component | Gives you | Listen on |
|---|---|---|
| node_exporter | host CPU, memory, disk (including the `pb_root` filesystem), network; plus Citadel state through its textfile collector (§6) | `127.0.0.1:9100` |
| cAdvisor | per-container CPU, memory, block IO, network, labelled by tenant | `127.0.0.1:8081` |
| dockerd metrics | engine-level metrics: container lifecycle actions, daemon health | `127.0.0.1:9323` |
| collector agent (push topology only) | scrapes the three above and forwards the samples, e.g. Prometheus in agent mode, Grafana Alloy or an OpenTelemetry Collector | no listener needed |

**Backend (anywhere)**

A Prometheus-compatible store with alerting, such as Prometheus, Mimir, Thanos or
VictoriaMetrics, plus Grafana. Either can be self-hosted on another node or a hosted
service.

**Why off-host is better.** A backend on the Citadel host:
- goes down with the host, so it cannot alert that the host is down;
- competes with tenants for disk and memory;
- adds dashboards and a query API to a machine whose job is isolating tenants.

### Topologies

1. **Push (recommended).** The collector agent scrapes the exporters on loopback and
   sends the samples out with `remote_write` over TLS. There is no inbound port on the
   Citadel host, and it works the same with a hosted service and with a self-hosted
   backend. Alert rules run in the backend: an agent does not evaluate them.
2. **Pull.** An external Prometheus scrapes the exporters directly. They must then listen
   on an interface the backend can reach. Prefer a private network or VPN, allow only the
   backend's address on `INPUT`, and use TLS with authentication. node_exporter supports
   both through `--web.config.file`. cAdvisor and dockerd do not, so put an
   authenticating TLS proxy on the host in front of them, or use the push topology.
3. **All on one host.** Prometheus and Grafana run next to Citadel, on loopback. This is
   fine for development or a single small host. You then need an external heartbeat
   (dead man's switch) to learn about the host itself failing.

Ports to avoid: `8080` (the portal's default `portal_addr`, and cAdvisor's default), `5000`
(the local registry), and the edge port (`edge_http_port`, default `80`).

## 3. Placement rules (read first)

The monitoring stack runs in the **platform zone** (design §3). Exporters that read
`/sys`, `/proc` or the Docker socket are as powerful as host root. They must sit where no
tenant can reach them.

- **Use host networking and bind to `127.0.0.1`.** The platform's `DOCKER-USER` chain drops
  forwarded traffic to RFC1918, CGNAT, loopback and link-local space **for every
  container, not just tenants**, and the only published port it admits is the edge's
  (design §9.5, `internal/netpolicy/rules.go`). The effects on a bridged monitoring
  container:
  - a port it publishes is unreachable from off the host;
  - it cannot reach targets on other Docker bridges or on a private LAN.

  Containers on the *same* bridge still talk to each other, and host-network processes are
  unaffected, because neither path crosses `FORWARD`.
- **Never attach monitoring to a `t-*` network or the egress network.** Never put an
  exporter inside a tenant container.
- **Do not add your own `DOCKER-USER` accepts.** The control plane owns that chain and
  asserts its order every tick (design §9.6). An accept above the denies is also a hole
  every tenant can use.
- **Under `userns-remap`** (required for production, design §4), a container that uses the
  host network or `--privileged` needs `--userns=host` (`userns_mode: host` in Compose).
  Docker refuses to start it otherwise.
- **INV-15 still holds.** cAdvisor needs the Docker socket. That is acceptable for a
  host-network platform container that no tenant can reach. It is never acceptable for
  anything attached to a tenant network.
- **Traffic to an external backend.** A host-network process sends through `OUTPUT` and
  receives through `INPUT`, so the `DOCKER-USER` denies do not apply. A collector agent can
  `remote_write` to a backend on a private, VPN or CGNAT address, and a pull-mode
  Prometheus can reach exporters through the host firewall's `INPUT` rules. A
  bridged agent could do neither (see the first rule).
- **If the backend runs on the Citadel host**, keep Grafana and the Prometheus UI on
  loopback. Reach them through an SSH tunnel (`ssh -L 3000:127.0.0.1:3000 <host>`) or a
  host reverse proxy with authentication.

## 4. Docker engine metrics

Add `metrics-addr` to `/etc/docker/daemon.json`. **Merge it in**: keep the existing
`runtimes`, `dns`, `userns-remap` and `firewall-backend` keys.

```json
{
  "metrics-addr": "127.0.0.1:9323"
}
```

Then run `systemctl restart docker`. Restarting the daemon stops every container, so
schedule it, and check that the platform containers and tenants are back afterwards
(`citadel fleet`). Afterwards re-run
`test/netprobe/`: design §4 requires that after any engine change.

These metrics describe the engine only. Per-container usage comes from cAdvisor.

## 5. Running the collectors (and an on-host backend)

Use any deployment method: Compose, systemd units or distribution packages. Whichever you
choose, configure each component as follows. In containers, pin every image by digest, as
the platform does with its own images.

**Every containerised component:**
- host networking, bound to `127.0.0.1` (§3), or for pull mode to the private interface
  the backend scrapes from;
- `--userns=host` (`userns_mode: host`) when the daemon runs with userns-remap;
- never attached to a `t-*` network or the egress network.

**node_exporter**
- `--web.listen-address=127.0.0.1:9100`.
- `--collector.textfile.directory=<dir>`, the directory the §6 script writes to. Mount it
  read-only.
- In a container: the host root mounted read-only (for example at `/host`, with
  `rslave`), `--path.rootfs=/host`, and the host PID namespace. Otherwise filesystem and
  process figures describe the container, not the host.

**cAdvisor**
- `--listen_ip=127.0.0.1 --port=8081`. Its default `8080` collides with the portal.
- `--docker_only=true`, which leaves out systemd slices and other non-container cgroups.
- `--store_container_labels=false --whitelisted_container_labels=v2p.tenant,v2p.rehearsal`.
  This exports only the labels the dashboards need, as `container_label_v2p_tenant` and
  `container_label_v2p_rehearsal`.
- Privileged, with `/dev/kmsg` (for OOM events). Read-only mounts of `/`, `/var/run` (the
  Docker socket), `/sys`, `/dev/disk` and the Docker data root.
- **With userns-remap, the data root is not `/var/lib/docker`.** It is
  `/var/lib/docker/<uid>.<gid>/`. Mount the path that
  `docker info --format '{{.DockerRootDir}}'` prints at `/var/lib/docker` in the container.
- Images are published at `ghcr.io/google/cadvisor` (v0.53.0 was tested, see below).

**Collector agent (push topology)**
- Scrape jobs as in §7. A `remote_write` to the backend with TLS and the backend's
  credentials.
- Keep the credentials in a file readable only by the agent, not in a world-readable
  config or an environment variable visible through `docker inspect`.
- Prometheus agent mode is `--agent`. It keeps a small write-ahead log, so outages of the
  backend are buffered rather than lost. Give the WAL directory persistent storage outside
  `pb_root`.
- Add an `external_labels` entry naming the host (for example `host: citadel-1`), so one
  backend can hold several Citadel hosts apart.

**Prometheus and Grafana, only if they run on the Citadel host**
- Prometheus: `--web.listen-address=127.0.0.1:9090`, persistent `--storage.tsdb.path`, and
  a `--storage.tsdb.retention.time` that fits the disk. The TSDB must not compete with
  `pb_root` for space unchecked.
- Grafana: `GF_SERVER_HTTP_ADDR=127.0.0.1` (port `3000`), persistent `/var/lib/grafana`,
  reached through an SSH tunnel or an authenticating reverse proxy, never published (§3).

**Tenant containers and cAdvisor.** Tenant containers are named `pb-<slug>` and labelled
`v2p.managed=true` and `v2p.tenant=<tenant id>`. Upgrade rehearsals carry `v2p.rehearsal=<job>`
and no tenant label. Tenants run under gVisor (`runsc`). cAdvisor v0.53.0 reports them
correctly with Docker's systemd cgroup driver, cgroup v2 and userns-remap. Verified on an
arm64 dev VM with Docker 29: a runsc container showed its `v2p.tenant` label, its memory
limit, and its CPU, memory working set, block IO, network, OOM and memory-pressure series.
After deploying, check it on your own host:

```sh
curl -s 127.0.0.1:8081/metrics | grep -c 'container_label_v2p_tenant="'
```

If that prints `0` while tenants are running, use the API bridge in §6 for per-tenant
figures. It reads the same cgroup counters the portal shows.

## 6. Bringing Citadel's state into Prometheus

Because the API is a unix socket, the simplest bridge is a timer. It calls the CLI and writes
a node_exporter textfile. Run it as root, so it can open the socket, with `--as` naming a
principal that has the operator flag (`citadel principal operator <id> --on`). The fleet view
is operator-only.

```sh
#!/bin/sh
# /usr/local/sbin/citadel-textfile — run every minute by a systemd timer or cron.
set -eu
OUT=/var/lib/node_exporter/textfile/citadel.prom
AS=${CITADEL_MONITOR_PRINCIPAL:?set to an operator principal}
tmp=$(mktemp "$OUT.XXXXXX")
trap 'rm -f "$tmp"' EXIT

citadel --json --as "$AS" fleet | jq -r '
  "# TYPE citadel_tenants gauge",
  "citadel_tenants \(.tenants)",
  "# TYPE citadel_tenants_failed gauge",
  "citadel_tenants_failed \(.failed // [] | length)",
  "# TYPE citadel_tenants_unhealthy gauge",
  "citadel_tenants_unhealthy \(.unhealthy // [] | length)",
  "# TYPE citadel_tenants_quarantined gauge",
  "citadel_tenants_quarantined \(.quarantined // [] | length)",
  "# TYPE citadel_pending_grants gauge",
  "citadel_pending_grants \(.pending_grants // [] | length)",
  "# TYPE citadel_breakglass_open gauge",
  "citadel_breakglass_open \(.breakglass_open // [] | length)",
  "# TYPE citadel_breakglass_unreviewed gauge",
  "citadel_breakglass_unreviewed \(.breakglass_unreviewed // [] | length)",
  "# TYPE citadel_attestation_mismatches gauge",
  "citadel_attestation_mismatches \(.attestation_mismatches // [] | length)",
  "# TYPE citadel_audit_chain_ok gauge",
  "citadel_audit_chain_ok \(if .audit_chain_head.ok then 1 else 0 end)",
  "# TYPE citadel_drift gauge",
  ( .drift // [] | group_by(.kind)[]
    | "citadel_drift{kind=\"\(.[0].kind)\",security=\"\(.[0].security)\"} \(length)" )
' >> "$tmp"

# Per-tenant figures from the API, for hosts where cAdvisor cannot see runsc
# sandboxes. One Docker stats call per running tenant. Sorted at the end so
# each metric's samples are contiguous, as the exposition format expects.
citadel --json --as "$AS" tenant list | jq -r '.[].tenant.slug' | while read -r slug; do
  citadel --json --as "$AS" tenant status "$slug" | jq -r --arg s "$slug" '
    "citadel_tenant_up{tenant=\"\($s)\"} \(if .instance.observed_state == "healthy" then 1 else 0 end)",
    "citadel_tenant_restarts{tenant=\"\($s)\"} \(.instance.restart_count)",
    (if .stats then
      "citadel_tenant_mem_bytes{tenant=\"\($s)\"} \(.stats.MemBytes)",
      "citadel_tenant_mem_limit_bytes{tenant=\"\($s)\"} \(.stats.MemLimit)",
      "citadel_tenant_mem_max_events_total{tenant=\"\($s)\"} \(.stats.MemMaxEvents)"
     else empty end),
    (if .disk then "citadel_tenant_disk_used_bytes{tenant=\"\($s)\"} \(.disk.used_bytes)" else empty end)
  ' || true
done | sort >> "$tmp"

chmod 0644 "$tmp"
mv "$tmp" "$OUT"
trap - EXIT
```

The rename at the end is what makes the file atomic: node_exporter never reads a
half-written file. Remove the per-tenant loop if cAdvisor already covers tenants. Run
`promtool check metrics < citadel.prom` once to validate the output.

## 7. Scrape configuration

The same scrape jobs serve a collector agent (push), an on-host Prometheus, or an external
Prometheus (pull). In pull mode, replace `127.0.0.1` with the host's private address and add
the TLS and authentication settings. Example for a Prometheus agent pushing to a remote
backend:

```yaml
# prometheus.yml (agent mode: prometheus --agent)
global:
  scrape_interval: 30s
  external_labels:
    host: citadel-1

remote_write:
  - url: https://metrics.example.net/api/v1/push
    basic_auth:
      username: citadel-1
      password_file: /etc/prometheus/remote-write.password

scrape_configs:
  - job_name: node
    static_configs: [{ targets: ["127.0.0.1:9100"] }]

  - job_name: docker
    static_configs: [{ targets: ["127.0.0.1:9323"] }]

  - job_name: cadvisor
    static_configs: [{ targets: ["127.0.0.1:8081"] }]
    metric_relabel_configs:
      # v2p.tenant -> tenant, so cAdvisor and textfile series share a label.
      - source_labels: [container_label_v2p_tenant]
        regex: (.+)
        target_label: tenant
      # Rehearsals are short-lived and not the tenant; keep them out of tenant panels.
      - source_labels: [container_label_v2p_rehearsal]
        regex: .+
        action: drop
```

A Prometheus that evaluates rules (on-host or external, not the agent) loads §8's rules
with `rule_files: [citadel-rules.yml]`. A hosted backend usually takes them through its own
ruler or Grafana alerting.

The cAdvisor `tenant` label is the tenant **ID**. The textfile script labels by **slug**. Pick
one, or add the slug to the script's output if you need to join the two.

## 8. Grafana and alerts

Point Grafana at the backend. If you self-host Grafana, provision the datasource:

```yaml
# <grafana provisioning dir>/datasources/prometheus.yml
apiVersion: 1
datasources:
  - name: Prometheus
    type: prometheus
    url: https://metrics.example.net/prometheus   # or http://127.0.0.1:9090 on-host
    isDefault: true
```

Useful queries:

| Panel | PromQL |
|---|---|
| tenant CPU (cores) | `sum by (tenant) (rate(container_cpu_usage_seconds_total{tenant!=""}[5m]))` |
| tenant memory vs limit | `container_memory_working_set_bytes{tenant!=""} / container_spec_memory_limit_bytes{tenant!=""}` |
| tenant disk reads | `sum by (tenant) (rate(container_fs_reads_bytes_total{tenant!=""}[5m]))` |
| `pb_root` filesystem free | `node_filesystem_avail_bytes{mountpoint="/srv/citadel"} / node_filesystem_size_bytes{mountpoint="/srv/citadel"}` (if `pb_root` is its own mount) |
| platform drift | `sum by (kind) (citadel_drift)` |
| tenant memory stalls | `sum by (tenant) (rate(container_pressure_memory_stalled_seconds_total{tenant!=""}[5m]))` |
| memory-limit hits (API bridge) | `increase(citadel_tenant_mem_max_events_total[15m])` |

Read memory and disk reads together. Under runsc the sandbox's page cache of `pb_data` is
charged to the container. A tenant that sits at its memory limit **and** reads near the
`tenant_io_read_bps` cap is thrashing: its data no longer fits. The reconciler flags it as
`thrashing` drift. The fix is `citadel tenant resize` (or trimming the tenant's data), not a restart.

Starting alert rules:

```yaml
# citadel-rules.yml
groups:
  - name: citadel
    rules:
      - alert: CitadelSecurityDrift
        expr: sum(citadel_drift{security="true"}) > 0
        labels: { severity: page }
        annotations: { summary: "enforcement without a grant; see `citadel fleet` (design §14.5)" }
      - alert: CitadelDrift
        expr: sum by (kind) (citadel_drift{security="false"}) > 0
        for: 15m
      - alert: CitadelAuditChainBroken
        expr: citadel_audit_chain_ok == 0
        labels: { severity: page }
      - alert: CitadelTenantsFailed
        expr: citadel_tenants_failed > 0
        for: 5m
      - alert: CitadelBreakglassUnreviewed
        expr: citadel_breakglass_unreviewed > 0
        for: 24h
      - alert: CitadelStateStale
        expr: time() - node_textfile_mtime_seconds{file=~".*citadel.prom"} > 300
        annotations: { summary: "citadel-textfile has not run; the control plane may be down" }
      - alert: CitadelHostSilent
        # Push: no samples arrive at all. Pull: the scrape fails (up == 0).
        # Only meaningful when the backend is off the Citadel host.
        expr: up{job="node"} == 0 or absent_over_time(up{job="node", host="citadel-1"}[5m])
        labels: { severity: page }
      - alert: HostDiskLow
        expr: node_filesystem_avail_bytes{mountpoint="/srv/citadel"} / node_filesystem_size_bytes{mountpoint="/srv/citadel"} < 0.1
        for: 10m
```

`CitadelStateStale` matters: if the control plane is down the script fails, the file stops
updating, and every other Citadel alert goes silent. `CitadelHostSilent` does the same job
for the whole host. `absent_over_time` needs one selector per host (the `host` external
label from §7). With an on-host backend, neither alert can fire when the host is down; use
an external heartbeat instead (§2).

## 9. Logs (optional)

To ship logs to Loki, run a host-network collector such as Grafana Alloy. Give it:

- `<pb_root>/logs/*/app.log`, with the `tenant` label taken from the directory name;
- the `controlplaned` output (the journal, if it runs under systemd).

Tenant logs are **tenant-written content**. A tenant can print anything, including lines
built to look like platform messages. Never let a log line trigger an action, and never
treat one as evidence of what the platform did. That is the audit log's job (design §14.4).

## 10. What not to do

- **No TCP metrics or admin listener on the edge Caddy.** The edge joins every tenant
  network, so any port it listens on is reachable from every tenant. That is why its admin
  API is a unix socket (design §10).
- **No exporter, agent or sidecar on a tenant network**, and nothing with the Docker socket
  that a tenant can reach (INV-15).
- **No public bind** for Grafana, Prometheus or the exporters without authentication in
  front of them.
- **No hand-written `DOCKER-USER` rules** to make a bridged monitoring container reachable.
  Use host networking instead (§3).
