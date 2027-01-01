# Contributing

Thanks for helping with crakit. This page explains how to report a problem and how to send a change.

## Reporting a problem

Open an issue on GitHub. Include the host OS and architecture (`uname -a`, `/etc/os-release`), Docker
and Compose versions, the active profiles, and the exact command and error output. Never paste
passwords, tokens, private keys, or contents of `.env` or `secrets/`.

For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Sending a change

1. Read [AGENTS.md](AGENTS.md). It applies to people and AI tools alike: it covers repo layout,
   least-code rules, safety boundaries, and what counts as done.
2. Open an issue first for changes larger than a small fix so we can agree on the design before
   writing code.
3. Keep Compose files, Go code, scripts, and docs in sync.
4. Run `crakit check` (or `go run ./cmd/crakit check`) before opening a pull request:

   ```sh
   crakit check
   ```

5. Open a pull request against `main`. Describe what changes for the operator and how you verified
   it. State any runtime checks that were skipped or untested.

## CI and image publishing

- `.github/workflows/e2e.yml` runs end-to-end verification on `main` pushes, pull requests touching
  Compose, Go, config, or host paths, and manual dispatch. It boots `core` with `local-ca`
  (`step-ca`), Dependency-Track `5.2.3`, and the optional `oscrat`, `sso`, and `observability`
  profiles, and checks `crakit product add`, 2 MiB streaming `/v1/release`, DT v5 webhooks, and
  `crakit-exporter` metrics.
- `.github/workflows/publish-images.yml` builds and pushes multi-arch (`linux/amd64` and
  `linux/arm64`) `crakit`, `oscrat-frontend` (Matomo disabled), and `oscrat-jobrunner` pinned to
  `arifbalik/OSCRAT@2b01c16` to GHCR. Upstream `Dockerfile.jobrunner` installs `syft` unpinned.
  Keyless Cosign signing runs automatically when the repository is public, or when opted in via
  `sign_on_private` on manual dispatch.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org), such as
`fix(firewall): allow intra-bridge traffic on internal networks`. Keep test results out of the commit
message. Stage only the paths belonging to your change.

## Docs

A change operators notice updates the doc that owns it: [README.md](README.md) for the overview,
[docs/architecture.md](docs/architecture.md) for boundaries and layout, [docs/triage.md](docs/triage.md)
for webhook and ingest behavior, and [host/README.md](host/README.md) for Debian host setup.
Use full sentences, plain punctuation (commas and colons, no em-dash or arrow filler), and lines of
at most 120 columns where practical.

## License

crakit is licensed under Apache-2.0 ([LICENSE](LICENSE)). Third-party component licenses are tracked in
[docs/licenses.md](docs/licenses.md).
