# `deploy/`: running a Radix testnet node

This directory holds the deployment artefacts. Three of them predate PLAN O-4 (`install-node.sh`,
`radix-node.service`, and the docs they implement); the rest are O-4's monitoring stack.

| File | What it is |
|---|---|
| `install-node.sh` | installs the node under `/opt/radix` with a data directory at `/var/lib/radix` (root-owned paths; read it before running it). |
| `radix-node.service` | the systemd unit. Its `StandardOutput=journal` is why the JSONL log also reaches journald: `node.log` on disk and the journal carry the same records. |
| `prometheus.yml` | scrape configuration for one node. `/metrics` is an alias of the versioned route `/rpc/v1/metrics`, and the bearer token travels in the `Authorization` header exactly as it does for every other `/rpc/v1` request. No second HTTP server is started. |
| `alerts.yml` | Prometheus alerting rules: tip lag, no peers, mempool saturation, disk low/critical, not-syncing, and scrape-down. Each rule states its threshold and links the runbook section that says what to do (`docs/RUNBOOKS.md`). |
| `grafana/radix-node-dashboard.json` | a Grafana dashboard ("Radix testnet node (O-4 monitoring)") with the four required signals plus the node-health panels that say whether those signals can be trusted. Import it through Grafana's *Dashboards -> Import* and pick the Prometheus data source when prompted. |
| `promtail.yml` | ships `node.log` to Loki. The node's structured log is documented in `docs/O-4-MONITORING.md` section 6. |

**What is verified here, and what is not.** These files are real, loadable configuration:
`deploy/alerts.yml` and `deploy/prometheus.yml` parse with a YAML parser and are
structurally checked, and the dashboard JSON parses and has its PromQL checked against the
node's actual exposition by `tests/test_o4_monitoring.py`. The rules were **not** run
against a live Prometheus and the dashboard was **not** opened in Grafana in this
environment -- no Prometheus, Grafana, Loki or Promtail is installed -- so the honest claim
is "schema-valid and metric-checked", not "deployed and exercised". The node-side
measurements (endpoint cost, auth, series count, metric existence) ARE executed; see
`docs/O-4-MONITORING.md`.

Quick start on a box that has the stack:

```sh
# 1. the node's token file (0600) -- the same one rpc.json names
install -m 600 /dev/null /var/lib/radix/rpc-token
python -c "import secrets; print(secrets.token_urlsafe(32))" > /var/lib/radix/rpc-token

# 2. Prometheus
install -D -m 644 deploy/prometheus.yml /etc/prometheus/prometheus.yml
install -D -m 644 deploy/alerts.yml     /etc/prometheus/alerts.yml
promtool check config /etc/prometheus/prometheus.yml

# 3. Grafana -- import through the API (the wrapped body Grafana's endpoint expects) or
#    through Dashboards -> Import; the dashboard prompts for the Prometheus data source.
python - <<'PY' > /tmp/radix-dashboard.json
import json
with open("deploy/grafana/radix-node-dashboard.json", encoding="utf-8") as snap:
    print(json.dumps({"dashboard": json.load(snap), "overwrite": True}))
PY
curl -sS -H "Content-Type: application/json" \
     -H "Authorization: Bearer $GRAFANA_TOKEN" \
     --data-binary @/tmp/radix-dashboard.json \
     http://127.0.0.1:3000/api/dashboards/db
rm -f /tmp/radix-dashboard.json

# 4. Log shipping
install -D -m 644 deploy/promtail.yml /etc/promtail/config.yml
```

The commands above are **UNTESTED** on this machine (there is no systemd, no Prometheus,
no Grafana and no Loki here). They are the documented path, not an execution record; the
tested parts are the node endpoint and the file/structure checks listed above.
