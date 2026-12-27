# Security policy

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report them privately using GitHub
Security Advisories on this repository (Security tab, Report a vulnerability).

Include a clear description, affected files or profiles, reproduction steps on a disposable test
instance, and potential impact. Do not include real secrets, customer data, or production logs.

## Supported versions and response

crakit is currently pre-1.0 on the `main` branch. Security fixes are applied directly to `main` and
documented in [CHANGELOG.md](CHANGELOG.md). Triage and remediation are best-effort with no guaranteed
SLA prior to 1.0.

## Scope

In scope for this repository:

- The `crakit` Go CLI, triage bridge, and exporter (`cmd/crakit/`, `internal/`).
- Docker Compose wiring, network isolation, and rendered config templates (`docker-compose.yml`,
  `config/`).
- Debian 13 host hardening, firewall, secret-loading, and backup scripts (`host/`).

Out of scope for this repository: vulnerabilities inside upstream third-party container images
(Traefik, Dependency-Track, OSCRAT, SeaweedFS, PostgreSQL, Grafana, hawkBit, Gitea, Woodpecker, GitLab,
Headscale, Authelia, Restic, step-ca, VictoriaMetrics, VictoriaLogs, Prometheus). Report those to their
respective upstream projects, and open a GitHub Security Advisory here only if crakit's wiring or image
pinning exposes them.

For network boundaries and hardening details, see [docs/architecture.md](docs/architecture.md).
