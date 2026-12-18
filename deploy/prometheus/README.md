# Prometheus rules

Stashyard's SLO recording rules and burn-rate alerts live in one plain Prometheus rule file,
[`deploy/helm/stashyard/files/stashyard-slo-rules.yaml`](../helm/stashyard/files/stashyard-slo-rules.yaml). The
Helm chart wraps that same file in a PrometheusRule (`metrics.prometheusRule.enabled`); without Kubernetes, load it
directly. [Observability](../../docs/observability.md#slos-and-alerts) describes the SLOs and has a runbook for
each alert.

Copy the file next to your Prometheus configuration and list it under `rule_files`:

```yaml
# prometheus.yml
rule_files:
  - stashyard-slo-rules.yaml

scrape_configs:
  - job_name: stashyard
    static_configs:
      - targets: ["stashyard-1.example.org:9090", "stashyard-2.example.org:9090"]
```

Check it, and run its tests, with promtool (the tests are
[`stashyard-slo-rules.test.yaml`](../helm/stashyard/files/stashyard-slo-rules.test.yaml), beside it):

```sh
promtool check rules stashyard-slo-rules.yaml
promtool test rules stashyard-slo-rules.test.yaml
```

Then reload Prometheus (`SIGHUP`, or `POST /-/reload` with `--web.enable-lifecycle`). Alertmanager routes the
alerts by their `severity` label: `page` or `ticket`.

The rules sum over every Stashyard series the Prometheus scrapes, so they assume one Stashyard install per
Prometheus. To watch several installs from one Prometheus, add a selector (such as `job`) to each metric in your
copy. A copy does not follow updates: compare it with the file in each release.

The [Grafana dashboard](../grafana/stashyard-dashboard.json) has an SLO row (error budget left, burn rate) built on
these recording rules.
