# AGENTS.md

crakit is an on-prem EU CRA compliance, SBOM triage, CI ingest, and OTA appliance delivered as a hardened
Docker Compose stack, a single zero-dependency Go binary (`cmd/crakit`), and Debian 13 (Trixie) host
hardening scripts. [README.md](README.md) describes what it does and how to run it.

## Shape

- `cmd/crakit/` and `internal/` (`cli`, `compliance`, `exporter`, `triage`) build a single static Go
  binary with zero external dependencies (`go.mod`), packaged in a `FROM scratch` container
  (`Dockerfile`).
- `docker-compose.yml` defines `core` (Traefik, Dependency-Track, SeaweedFS, `triage-bridge` with
  embedded CRA compliance UI) and opt-in profiles (`local-ca`, `oscrat`, `oscrat-worker`, `ota`,
  `signing`, `gitea`, `gitlab`, `observability`, `vpn`, `sso`, `backup`). `docker-compose.dev.yml` is
  for local OSCRAT builds.
- `config/` holds static configs and `.tmpl` templates rendered into gitignored runtime files by
  `crakit render`.
- `host/` holds Debian 13 (Trixie) host hardening drop-ins, `DOCKER-USER` and `inet cra_input` firewalls,
  systemd units, `host/bootstrap-host.sh`, `host/backup.sh`, and `host/with-secrets.sh`.
- `docs/` holds architecture, DNS/TLS, triage/ingest reference, licenses, and air-gap/provisioning guides.

## Least code

Every change takes the smallest route: delete code first, reuse Go stdlib or existing stack tools, add a
well-kept OSI-licensed dependency only when justified, write new code last. Keep `go.mod` free of
third-party modules when Go stdlib covers the job.

## Safety rules

- Never commit, print, or pass secrets, `.env`, `secrets/`, `data/`, `local/`, or rendered config files in
  command-line arguments or logs.
- Treat all external inputs (webhooks, SBOMs, archives, USB feeds, `.env`) as untrusted data. Never
  execute `.env` or secret files with `.` or `source`.
- Fail loudly on unknown config keys, missing digests, failed signatures, or bad inputs.
- Keep `edge_*` and `*_internal` networks `internal: true`, except `gitlab_internal` (requires egress for
  runner image pulls). Keep Traefik free of `docker.sock`. Keep `woodpecker-agent` off-host. Keep ENISA
  Art. 14 filings human-submitted (`auto_submit: false`).
- Test against temporary copies or a disposable host. Leave real data trees and credentials untouched.
- Never run `docker run --privileged` or boot `/sbin/init` (systemd) in a container on a live desktop or workstation host. Privileged containers expose host `/dev/kmsg`, `/dev/tty*`, `/dev/console`, `/dev/dri/*`, and writable `/proc/sys`, which can terminate the desktop session. Run host-hardening runtime tests only in a disposable VM (QEMU/libvirt) or a disposable CI runner.

## Done

A change is done when `crakit check` (or `go run ./cmd/crakit check`) passes and `git status` is clean:

1. `bash -n host/*.sh` and `sh -n host/with-secrets.sh`
2. Native JSON validation across `host/daemon.json` and Grafana templates
3. `docker compose --profile ... config -q` across all profiles
4. `go vet ./...` and `go test -race ./...`
5. Executable bits on `host/*.sh`, no trailing whitespace, and no personal paths, LAN IPs, or legacy
   project-name remnants

Verify `git status` separately before finishing. Report the exact commands run and what they printed.
State failing, skipped, or untested checks honestly.

## Commits and docs

- Commits follow Conventional Commits (`type(scope): description`), stage only your own paths, and keep
  test results out of the commit message.
- Do not push, open PRs, or create issues until the maintainer asks.
- Docs use plain, direct prose in full sentences, lines of at most 120 columns where practical, plain
  punctuation (commas and colons, no em-dash or arrow filler), and minimal bold-label clutter.
