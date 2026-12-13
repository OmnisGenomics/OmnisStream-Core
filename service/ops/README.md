# Ops Pack

This directory contains ready-to-use operational assets for `omnisstreamd`.

## Grafana

- Import `ops/grafana/omnisstreamd-dashboard.json` into Grafana.
- The dashboard expects a Prometheus datasource (Grafana will prompt for it on import).

## Prometheus

- Load `ops/prometheus/omnisstreamd-alerts.yml` as a rule file.
- Alerts assume `omnisstreamd` metrics are being scraped from `GET /metrics`.

