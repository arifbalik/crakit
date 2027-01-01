# Domains, DNS, and TLS

`crakit` routes each service under a dedicated subdomain of `CRA_DOMAIN` (default `cra.local`) through
Traefik on ports 80 and 443.

## Production (wildcard DNS and TLS)

1. Point `*.cra.example.com` and `cra.example.com` at your `crakit` host.
2. Place your TLS certificate chain at `./secrets/tls/tls.crt` (mode `0444`) and private key at
   `./secrets/tls/tls.key` (mode `0400`).
3. Set `CRA_DOMAIN=cra.example.com` in `.env` and run `crakit render` to update Traefik, Headscale,
   Authelia, and the Grafana home hub.

## Local lab (`cra.local` and `/etc/hosts`)

When using the built-in `--profile local-ca` certificate authority (`step-ca`), map the host IP and
subdomains in `/etc/hosts` on your workstation:

```text
127.0.0.1 cra.local compliance.cra.local grafana.cra.local oscrat.cra.local sbom.cra.local sbom-api.cra.local ingest.cra.local sign.cra.local auth.cra.local git.cra.local ci.cra.local ci-grpc.cra.local ota.cra.local ota-ui.cra.local ota-ddi.cra.local vpn.cra.local
```

Import `./secrets/tls/ca.crt` into your OS or browser trust store, then open
`https://compliance.cra.local` or `https://sbom.cra.local` (or `https://cra.local` when
`--profile observability` is enabled). JVM services (`dtrack-apiserver`,
`hawkbit`, and `hawkbit-ui`) automatically import `./secrets/tls/ca.crt` into a runtime truststore
alongside default public CAs so internal OIDC discovery against `https://auth.<domain>` works without
extra setup.

On LAN hosts whose `/etc/resolv.conf` uses a private DNS server (such as `10.x.x.x` or `192.168.x.x`),
`host/apply-firewall.sh` automatically allows UDP and TCP port 53 to those host resolvers from
`dtrack_egress` and `backup_egress` while blocking all other private and metadata traffic.

## Private host behind NAT (Named Cloudflare Tunnel)

When `crakit` runs on a private LAN with no public inbound ports, run a Named `cloudflared` tunnel on
the host targeting `https://127.0.0.1:443`:

- Expose only machine endpoints (`ota-ddi.<domain>`, `ingest.<domain>`, and optionally
  `sign.<domain>`) directly without Cloudflare Access, relying on per-device hawkBit `TargetToken`,
  `CRA_INGEST_TOKEN`, and `CRA_SIGN_TOKEN`.
- Keep admin UIs (`cra`, `compliance`, `grafana`, `ota-ui`, `ota`, `sbom`, `sbom-api`, `oscrat`,
  `auth`) off the tunnel (LAN or Headscale VPN only) or gate them behind Cloudflare Access Zero Trust
  in addition to Authelia SSO.
- Keep subdomains single-level (`*.<domain>`) so Cloudflare Universal SSL covers them automatically.
