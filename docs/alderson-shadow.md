# Alderson shadow-mode development module

Run [Alderson](https://github.com/divergentlabsxyz/alderson) (Apache-2.0, Rust + ONNX Runtime CPU
sidecar) in shadow mode alongside `--profile observability` for development and evaluation. Traefik
remains the edge proxy; `aldersond` has no host ports, no Traefik routes, and no inline blocking.

## Status and limitations

Alderson is a research preview pinned to
`divergentlabsxyz/alderson@8049c5ab78570e7dbc3494d6b3b7855d04ff09aa` with Hugging Face weights
`divergentlabs/alderson@a46d307c83140c455e5c640241f201c962e43689`. Schemas, thresholds, and weights
may change across upstream releases.

The shadow feed reads Traefik JSON access logs, which redact `Authorization`, `Cookie`, and
`Set-Cookie` and omit request bodies. Body-borne payloads cannot be detected in this mode. All
verdicts are advisory only (`auto_submit: false`); never wire shadow alerts to automated ENISA
Article 14 filings.

## 1. Fetch and verify model weights

Download the five ONNX bundle files and verify their pinned SHA-256 digests:

```sh
./host/fetch-alderson-models.sh
```

Files are stored in `./data/alderson-models/onnx` (override with `ALDERSON_MODELS_DIR`). On
air-gapped hosts, stage that directory offline and verify checksums before starting the stack:

```sh
./host/fetch-alderson-models.sh --check
```

## 2. Build and start `aldersond`

Layer `docker-compose.alderson.yml` on top of `docker-compose.yml`:

```sh
docker compose -f docker-compose.yml -f docker-compose.alderson.yml \
  --profile observability up -d --build
```

The container runs read-only with `cap_drop: [ALL]` and `no-new-privileges:true` on `obs_internal`,
logging alert JSONL to stdout and serving `/healthz`, `/metrics`, and `/v1/score` on
`http://aldersond:8080`. Because the runtime image removes `curl`, check readiness from another
container on `obs_internal`:

```sh
docker run --rm --network crakit_obs_internal node:22-bookworm-slim \
  node -e 'fetch("http://aldersond:8080/healthz").then(r=>r.text()).then(console.log)'
```

To scrape metrics in Prometheus, uncomment the `aldersond` job in `config/prometheus/prometheus.yml`
and restart `prometheus`.

## 3. Feed Traefik logs in shadow mode

Stream Traefik JSON access logs into `host/alderson-shadow-feed.py` (Python 3 stdlib only). Run it
inside a temporary container on `obs_internal` or over an SSH tunnel to port 8080:

```sh
docker compose logs --no-log-prefix -f traefik | \
  docker run --rm -i --network crakit_obs_internal \
    -v "$(pwd)/host/alderson-shadow-feed.py:/feed.py:ro" \
    python:3.13-slim python3 /feed.py \
      --url http://aldersond:8080/v1/score \
      --victorialogs-url http://victorialogs:9428/insert/jsonline \
      --only-alerts
```

The forwarder strips `Authorization`, `Cookie`, and `Set-Cookie`, ignores non-JSON startup lines,
marks every record with `mode: "shadow"` and `auto_submit: false`, and writes flagged alerts to
stdout and optionally VictoriaLogs.
