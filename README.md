<p align="center">
  <img src="app/static/pathscope-logo.svg" alt="PathScope" width="300" />
</p>

# PathScope — Network Path & Edge Monitor

PathScope helps you keep an eye on network latency, routes, DNS, and service availability.
Add a hostname in Admin to start monitoring it.

> **First time opening Admin?** Sign in with username **`admin`** and password **`password`**.
> PathScope will ask you to choose a new password before you can use the rest of Admin.
> Change it before making the app available to anyone you don’t trust: `password` is a
> shared default, not a secret.

Targets are loaded from `config.yaml` and can be added or edited from the Admin page.

Every 60s by default, each target runs:

1. **DNS timing and resolved-IP tracking** using the system/local resolver, so internal DNS,
  VPN DNS, and split-horizon names can be monitored.
2. **MTR path discovery** for hop-by-hop path, loss, latency, jitter/stdev, BGP origin ASN, announced prefix, and location enrichment. If MTR reports an unanswered hop, a matching-protocol traceroute is run and responsive results fill only those same-numbered gaps.
3. Optional **per-target tracepath sidecar** for UDP MTR targets, reporting independent UDP path-MTU and best-effort return-path asymmetry hints. It never replaces or modifies MTR hop metrics and does not apply the MTR DSCP/TOS marking.
4. **Final-destination endpoint probe** via per-target TCP-connect or ICMP ping settings.
5. **TCP connect checks** to configured target ports.
6. **TLS handshake timing** with SNI, including certificate-expiry warning text.
7. Optional **UDP STUN Binding Request** check when a target/port is confirmed to answer STUN.
8. **Path-change detection** by comparing responsive-hop signatures between successful runs.
9. **Baseline/anomaly context** against a configurable lookback window.
10. **Alert event logging** for path changes, endpoint and service failures, threshold crossings and recoveries, with optional webhook delivery. Threshold alerts fire on state transitions rather than on every poll.
11. **Target-impact investigations** start only when destination latency, jitter, or loss reaches or exceeds that target's effective alert threshold. Path changes and DNS/MTR/service failures remain available through their respective path, status, and alert data, but do not launch an investigation by themselves; path and service evidence is attached when a metric-triggered investigation occurs.

Results are stored in SQLite (`data/monitor.db`) and shown in a FastAPI + Chart.js UI with:

- status cards
- expandable recent-alert ticker
- full logged alerts page
- latency/loss/jitter charts
- hop-count/path stability chart
- custom time windows
- drag-to-select zoom on the destination latency chart; zoomed ranges also filter the hop-count chart, path view, and CSV export
- a high-contrast, draggable chart marker and time slider to inspect target-card state and the latest path at or before a selected point
- a bottom range navigator with step buttons to pan a zoomed time window backward and forward
- horizontal path visualization
- latest hop table with ET run timestamp and a network/ISP classification column
- CSV export

## Pages

- Dashboard: `http://localhost:8000/`
- Admin/config: `http://localhost:8000/admin`
- Alert history: `http://localhost:8000/alerts`
- Event snapshots: `http://localhost:8000/events`

The dashboard's **Recent target-impact events** section shows the four latest investigations for the selected target and time window. An investigation starts when destination latency, jitter, or loss reaches or exceeds its effective threshold; a per-target threshold overrides the global default. Path changes, DNS/MTR failures, and service failures do not start investigations by themselves, but path and service state are included as supporting evidence when a metric threshold is crossed. Open **Events** for saved snapshots and full context.

Recent alerts appear in a scrolling ticker beneath the sticky header. Use its **Alerts** shortcut for the full history, or expand the ticker for **View alert**, **View event** (when an investigation exists), and **Details** actions. The `/alerts` page retains logged alerts until you clear or prune history; automatic retention pruning removes alerts older than the configured period.

The dashboard auto-refreshes every 15 seconds without reloading the page. Each section is replaced in a single step and charts are updated in place, so the scroll position, selected target, and path-rail scroll are kept. Refreshes pause while the browser tab is hidden or a status card is being dragged, and run immediately when the tab becomes visible again.

Target-card latency, jitter, and loss capsules use the effective alert limits for that target: green below 75% of the limit, amber from 75% up to the limit, and red at or above the limit. Endpoint and path measurements use their corresponding latency, jitter, and loss limits. A changed path is shown in amber; an unchanged path is green.

The latest-path table includes the BGP origin ASN and announced prefix for globally routable hop IPs, using [Team Cymru's public IP-to-ASN mapping service](https://www.team-cymru.com/ip-asn-mapping); [IP-API](https://ip-api.com/) provides location fields. The table also identifies recognized Tier 1 ASNs, private IP ranges, CGNAT/shared addresses, loopback, link-local, multicast, reserved/non-public, public, and non-responsive hops. Private and CGNAT addresses are not sent to these lookup services. Tier 1 matches use exact ASN values from a curated list: AS174, AS701, AS1299, AS2914, AS3257, AS3320, AS3356, AS3491, AS4134, AS5511, AS6453, AS6762, AS7018, and AS12956. Tier 1 classification varies by source, so these labels are operational hints rather than a definitive ranking.

## Appearance

Use the arrow tab on the left edge to open the menu for page controls and navigation. Choose **Dark**, **Light**, or **Auto** for the theme; your choice is saved in this browser and shared across the Dashboard, Admin, Alerts, and Events pages.

**Auto** gradually shifts from deep navy at night to a lighter blue-toned palette in daytime, then dims toward evening, using the browser's local time. It keeps foreground text high-contrast throughout. The theme refreshes periodically and when a background tab becomes active.

## Quick start (native WSL/Linux recommended for path fidelity)

`mtr` and `traceroute` need Linux networking behavior. Tracepath is optional and does not require elevated privileges. For best path fidelity on Windows, run the app natively in WSL instead of rootless Podman.

```bash
cd ~/Codes/PathScope
cp config.example.yaml config.yaml
sudo apt-get update
sudo apt-get install -y mtr-tiny traceroute iputils-tracepath python3-full python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
sudo .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Then open [http://localhost:8000](http://localhost:8000)

`requirements.txt` is a hash-pinned lock file generated from `requirements.in`. When
changing direct dependencies, update `requirements.in`, install `pip-tools`, and regenerate
the lock with:

```bash
python -m pip install pip-tools
pip-compile --generate-hashes --allow-unsafe --resolver=backtracking \
  --output-file=requirements.txt requirements.in
```

The Docker base image is pinned by digest in `Dockerfile`; update that digest deliberately
when refreshing the Python image.

### SBOM and AI-assisted development

The [release SBOM workflow](.github/workflows/release-sbom.yml) runs when a GitHub Release
is **published** (pushing a tag alone does not trigger it). It checks out the release tag,
builds the Docker image, and uses Syft to generate a CycloneDX JSON inventory of components
detected in that image, including Python and operating-system packages. The SBOM is
available as a workflow artifact and as `pathscope-image.cdx.json` in the release assets.
The image is built on the runner for inventory; this workflow does not publish the image
to a container registry.

An SBOM is a component inventory, not a vulnerability scan or a compliance certification.
The Python dependencies are hash-pinned in `requirements.txt` and the Python base image is
pinned by digest. OS packages installed with `apt-get` are inventoried in the SBOM, but
their versions are not currently locked between builds.

When AI tools are used, contributors should review and test generated changes, avoid
including secrets or private operational data in prompts, and assess generated dependencies
before adding them. See the [AI-assisted development guidance](.github/copilot-instructions.md).

## Docker / Podman notes
`mtr` and traceroute need raw-socket privileges, while the optional tracepath sidecar does not. This is packaged for Linux/Docker (works fine on
Windows via Docker Desktop for basic use):

```bash
docker compose up --build -d
```

Then open [http://localhost:8000](http://localhost:8000)

Rootless Podman can run the web app, but MTR/traceroute path discovery may collapse to only the destination hop or fail raw-socket access depending on network mode. Traceroute is a best-effort gap filler, not a guarantee: routers may filter or rate-limit its probes. The tracepath sidecar is UDP-only; its MTU and asymmetry hints are kept separate because its route may differ from MTR's.

On first startup, the container copies `config.example.yaml` to `config.yaml` in the
checkout if the file is missing. Admin changes are saved to that host file, which is local
and excluded from Git. Admin sign-in uses HTTP Basic
authentication. On first startup, use **`admin` / `password`**; Admin will guide you
through setting a new password (at least 12 characters). You can change it later from
the same page. Until you do, keep PathScope on your own computer or trusted network.

## Configuration

Use `/admin` for routine changes:

- add/edit/delete targets
- optionally collect a separate UDP tracepath sidecar for targets using UDP MTR
- optionally delete target history when removing a target
- set per-target alert thresholds
- set per-target endpoint probe mode/count/port
- prune old run and alert history
- compact/VACUUM the SQLite database

Changes made in Admin are persisted back to `config.yaml` and scheduled immediately.

Important config blocks:

```yaml
mtr:
  count: 5
  protocol: tcp
  port: 443
  interval_seconds: 60

endpoint_probe:
  enabled: true
  protocol: tcp
  count: 5
  port: null

dns_sinkhole_ranges: []

baseline:
  days: 7

alerts:
  enabled: true
  webhook_url: null
  latency_ms: 250
  jitter_ms: 50
  loss_pct: 2
  path_change: true
```

Per-target overrides can be set from `/admin` or directly in YAML:

```yaml
- host: target.example.com
  label: Primary service endpoint
  tcp_ports:
    - 443
  alert_latency_ms: 220
  alert_jitter_ms: 45
  alert_loss_pct: 1
  alert_path_change: true
  endpoint_probe_enabled: true
  endpoint_probe_protocol: tcp
  endpoint_probe_count: 5
  endpoint_probe_port: 443
  # Optional UDP tracepath PMTU/asymmetry sidecar; only runs with mtr_protocol: udp.
  tracepath_enabled: false
  # Optional Statuspage-compatible JSON summary URL, checked only on an incident.
  status_page_url: null
```

To collect the optional tracepath sidecar for a target, set its effective MTR
protocol to `udp` and set `tracepath_enabled: true`. Tracepath sends an independent
UDP probe to the MTR port; it does not apply the target's DSCP/TOS marking.

### Target-impact investigations

The dashboard records an investigation when destination latency, jitter, or loss
reaches or exceeds its effective threshold and the prior comparable measurement
was below it (or unavailable). Per-target `alert_latency_ms`,
`alert_jitter_ms`, and `alert_loss_pct` settings override the corresponding global
`alerts:` values. Consecutive polls that remain above a threshold do not create
repeated investigations; an observed value below the threshold rearms the trigger.

Endpoint-probe metrics are the primary trigger signals. If endpoint probing is
disabled for a target, PathScope uses MTR metrics only from the hop whose address
matches the resolved destination IP; metrics from intermediate routers do not
start target-impact investigations. A path change, DNS/MTR failure, or service
check failure on its own does not start an investigation. When a metric crossing
does trigger one, the snapshot includes current path, probe, endpoint, and service
evidence to help determine whether those signals correlate with the impact.

Alert logging is separate from investigations: configured path-change, endpoint,
service, threshold, and recovery alerts can still appear in alert history and
trigger webhooks without creating an investigation snapshot. A path-change alert
links to an event only when its run also has a metric-triggered investigation.

Investigation snapshots include local probe evidence, RIPEstat BGPlay updates for
the destination's BGP prefix, and RIPEstat RPKI validation for its origin ASN.
When a status-page URL is not configured, PathScope checks a small set of known
provider mappings and a conventional `status.<domain>` endpoint for a
Statuspage-compatible JSON summary. The incident panel shows the candidate URL,
discovery source, and confidence. A manually configured public HTTPS status-summary
JSON URL overrides discovery. Status endpoints are queried only when a metric
threshold crossing starts an investigation; they must return JSON directly,
without a redirect, resolve to public IP addresses, and must not require URL
credentials or query-string tokens. An undiscovered or healthy status feed is not
evidence that the service is healthy. Known mappings currently cover GitHub,
Cloudflare, Discord, Fastly, Zoom, and Atlassian; direct `*.statuspage.io` targets
are also recognized.

The panel distinguishes local measurements from external signals. RIPEstat
collectors do not necessarily observe the monitored network's exact route, and a
status-page incident or BGP update is correlation evidence, not proof of cause.
Each run's snapshot is included in `GET /api/runs` as `incident_context`; the
`/api/incident-context` endpoint returns the latest snapshot in the selected window.

## API

- `GET /api/targets` — configured targets
- `POST /api/targets` / `PUT /api/targets/{host}` / `DELETE /api/targets/{host}` — target configuration
- `POST /api/admin/password` — set a new admin password (requires current HTTP Basic authentication; new password must be at least 12 characters)
- `GET /api/status?target=` — compact RAG/quality status for one target, suitable for external monitoring integrations
- `GET /api/latest` — current status per target, including effective alert limits used by the dashboard status cards; add `?at=<iso_timestamp>` to return the latest recorded status at or before that time
- `GET /api/alerts?limit=50` — logged alert events
- `GET /api/alerts?limit=10&recent_minutes=30` — recent dashboard alert window
- `GET /api/alerts?alert_id=<id>` — retrieve a specific alert event
- `GET /api/alerts/count?recent_minutes=30` — count of recent alert events shown beside the dashboard ticker
- `GET /api/events?limit=100` — saved target-impact investigation snapshots; optional `target`, `event_id`, and time-window filters
- `DELETE /api/alerts` — clear logged alert events only
- `GET /api/maintenance/stats` — row counts and DB size
- `GET /api/settings/retention` / `PUT /api/settings/retention` — automatic prune retention days
- `POST /api/maintenance/prune?retention_days=30` — prune old run history
- `POST /api/maintenance/vacuum` — compact SQLite DB/WAL
- `GET /api/summary?target=&window=1h|24h|7d|30d|custom` — time series for charts
- `GET /api/runs?target=&window=&limit=&at=` — raw run list; `at` returns runs at or before a selected snapshot time
- `GET /api/incident-context?target=&window=` — latest target-impact investigation context in the selected window
- `GET /api/runs/{id}/hops` — full hop-by-hop path for one run, including whether each hop came from MTR or traceroute fallback
- `GET /api/runs?target=...` includes optional per-run tracepath sidecar metadata for targets with `tracepath_enabled: true` and UDP MTR selected.
- `GET /api/export.csv?target=&window=` — CSV export for reports

Custom windows use ISO datetimes:

```text
/api/summary?target=target.example.com&window=custom&start=2026-09-24T12:00:00Z&end=2026-09-24T14:00:00Z
```

Invalid windows and malformed or reversed custom ranges return HTTP 400. Chart summaries
are evenly sampled to at most 2,000 points for responsiveness; CSV exports retain every
run in the selected range. In `/api/status`, `service_reachable` is `null` when no
service-port or endpoint probe is configured; an unconfigured service is not treated as
unreachable.

## Notes / things to double-check for your environment

- **Admin sign-in**: Admin is protected by a username and password. The first-time
  password is `password`; change it when prompted. Your new password is saved as a hash
  in your local `config.yaml`. If you manage the password with the
  `PATHSCOPE_ADMIN_PASSWORD_SHA256` environment variable, update that variable and restart
  PathScope instead; the password form will be disabled.
- **Read-only API access**: Dashboard and monitoring APIs are public by default so
  integrations can use them. To require the Admin credentials for these APIs, set
  `read_api_auth_required: true` in `config.yaml` or `PATHSCOPE_READ_API_AUTH_REQUIRED=true`.
  This also means the dashboard needs those credentials to load its data.
- **LDAP/SSO**: for Active Directory, Entra ID, Okta, Duo, or other SSO, put the app
  behind a reverse proxy such as NGINX, Caddy, Traefik, oauth2-proxy, Authelia, or
  an enterprise access gateway. Keep the app bound internally and let the proxy handle
  OIDC/SAML/LDAP auth, session cookies, MFA, groups, and TLS.

- **Exact firewall ports**: Service ports vary by provider and deployment. Confirm the
  requirements for your environment and update `tcp_ports` (and the STUN port, if used) in
  `config.yaml` — this app does not guess vendor-specific port ranges. Add any additional
  signaling or service hosts as new entries under `targets:`.
- **MTR probe type**: Some service edges may drop default ICMP/UDP-style traceroute probes
  while still answering TCP/443. The bundled config uses `mtr.protocol: tcp` and
  `mtr.port: 443` as a common starting point; adjust these settings for your environment.
  You can test TCP/443 manually with `mtr --tcp -P 443`.
  Each target can override MTR mode from `/admin`: TCP, UDP, or ICMP/ping-style MTR. ICMP
  MTR does not use a port; TCP/UDP MTR use the configured MTR port.
- **Endpoint probe mode**: the global `endpoint_probe:` block provides defaults, and each
  target can override endpoint probe enabled/protocol/count/port from `/admin`. TCP connect
  probes are the most reliable final-destination signal when ICMP is blocked. Use ICMP only
  when your network and target allow classic ping.
- **DNS sinkhole detection**: `dns_sinkhole_ranges` flags resolved IPs that land in
  configured security redirect/sinkhole networks. Set the ranges used by your environment;
  this uses only local/internal DNS resolution and does not call external public resolvers.
- **DSCP/TOS marking**: each target can set a DSCP value from `/admin`. The app applies it
  to MTR, TCP connect checks, TLS checks, endpoint probes, and STUN where the OS/tool supports
  setting IPv4 TOS. Linux tools use the TOS byte, so the app maps `TOS = DSCP << 2` (for
  example EF/46 becomes TOS byte 184). Common choices are CS0/0 for best effort, AF41/34 for
  video, CS5/40 for signaling, and EF/46 for voice/media testing.
- **Jitter meaning**: `dest_jitter_ms` is MTR probe standard deviation at the effective
  destination hop. It is a useful early-warning signal for unstable latency, but it is not
  true RTP/WebRTC media jitter. True media jitter requires a cooperating RTP/WebRTC/UDP
  receiver or a successful STUN/TURN synthetic check.
- **TLS timing**: `tls.enabled: true` adds a `tls/443` check beside `tcp/443` in status cards.
  It measures TCP+TLS handshake time using SNI for the target hostname.
- **Path-change detection**: a path-change alert means the responsive hop signature changed
  from the previous successful run. This is useful for carrier/routing drift, but it may fire
  when DNS load-balancing legitimately moves the target to a different edge.
- **Alerting**: configure thresholds and optional webhook under `alerts:` in `config.yaml`.
  Webhooks receive JSON with `target`, `severity`, `kind`, `message`, and `run_id`.
  Individual targets can override `alert_latency_ms`, `alert_jitter_ms`, `alert_loss_pct`,
  and `alert_path_change` from the `/admin` page or directly in `config.yaml`.
- **IP enrichment**: public hop IPs are sent to Team Cymru for BGP origin/prefix data and
  to `ip-api.com` for location data. Results are cached in memory using `geoip.cache_ttl_seconds`;
  the IP-API free tier is rate-limited (45 req/min). Both lookups are best-effort.
  For production-scale or offline use, replace the GeoIP HTTP lookup with a local MaxMind
  GeoLite2 `.mmdb` file via the `geoip2` package.
- **Multiple vantage points**: you can run this same container from multiple sites/regions
  (branch offices, cloud regions, home ISP) against
  the same or a shared dashboard/DB to compare path/latency by location — that's the
  biggest "what am I missing" gap versus a single-host MTR: MTR only tells you the path
  *from where you run it*, not from your agents' actual locations.
- **Target management security**: Admin can add/edit/remove monitored targets and write them
  back to `config.yaml`. Keep this app on a trusted internal network, enable local admin auth,
  or put SSO/IP allow-listing in front of it before exposing it more broadly.
- **Database cleanup**: `/admin` includes maintenance actions to prune history older than a
  chosen number of days and compact the SQLite database (`VACUUM`) afterward.

## Storage roadmap

See [docs/storage-and-timeseries-roadmap.md](docs/storage-and-timeseries-roadmap.md) for SQLite growth estimates, rollup ideas, and a future PostgreSQL/TimescaleDB migration path.

## Monitoring integrations

External monitoring systems can use `GET /api/status?target=<host>` for a compact per-target
health summary or `GET /api/latest` for all configured targets. The full dashboard remains
available for charts, alerts, and hop-level troubleshooting.

Run the focused regression suite with:

```bash
python -m unittest discover -s tests -v
```
