# Domains, DNS, and TLS

`crakit` routes each service under a dedicated subdomain of `CRA_DOMAIN` (default `cra.local`) through
Traefik on ports 80 and 443.

## Production (wildcard DNS and TLS)

1. Point a wildcard DNS record (`*.cra.example.com` and `cra.example.com`) at your `crakit` host.
2. Place your TLS certificate chain and private key at `./secrets/tls/tls.crt` (mode `0444`) and
   `./secrets/tls/tls.key` (mode `0400`).
3. Set `CRA_DOMAIN=cra.example.com` in `.env` and run `crakit render` to update Traefik, Headscale,
   Authelia, and the Grafana home hub.

## Local lab (`cra.local` and `/etc/hosts`)

When running with the built-in `--profile local-ca` certificate authority (`step-ca`), add the host IP and
subdomains to `/etc/hosts` on your workstation:

```text
127.0.0.1 cra.local grafana.cra.local oscrat.cra.local sbom.cra.local sbom-api.cra.local ingest.cra.local sign.cra.local auth.cra.local git.cra.local ci.cra.local ci-grpc.cra.local ota.cra.local ota-ui.cra.local ota-ddi.cra.local vpn.cra.local
```

Import `./secrets/tls/ca.crt` into your OS or browser trust store so HTTPS loads without warnings, then
open `https://sbom.cra.local` (or `https://cra.local` when `--profile observability` is enabled).
Containerized JVM services (`dtrack-apiserver`, `hawkbit`, and `hawkbit-ui`) automatically import
`./secrets/tls/ca.crt` into a runtime truststore alongside default public CAs so internal OIDC discovery
against `https://auth.<domain>` works out of the box.

On LAN hosts whose `/etc/resolv.conf` points to a private router DNS server (such as `10.x.x.x` or
`192.168.x.x`), `host/apply-firewall.sh` automatically allows UDP and TCP port 53 to those host resolvers
from `dtrack_egress` and `backup_egress` while continuing to block all other private and metadata traffic.

## Private box behind NAT (Named Cloudflare Tunnel)

When `crakit` runs inside a private LAN (such as an office server or Raspberry Pi) with no public inbound
ports, run a Named `cloudflared` tunnel on the host targeting `https://127.0.0.1:443`:

- Expose only machine endpoints (`ota-ddi.<domain>`, `ingest.<domain>`, and optionally `sign.<domain>`)
  directly without Cloudflare Access, relying on per-device hawkBit `TargetToken`, `CRA_INGEST_TOKEN`,
  and `CRA_SIGN_TOKEN`.
- Keep admin UIs (`cra`, `grafana`, `ota-ui`, `ota`, `sbom`, `sbom-api`, `oscrat`, `auth`) either off
  the tunnel (LAN / Headscale VPN only) or gated behind a Cloudflare Access Zero Trust policy in addition
  to Authelia SSO.
- Keep all subdomains single-level (`*.<domain>`) so Cloudflare Universal SSL covers them automatically
  without touching your apex site.
