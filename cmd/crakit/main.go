package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/arifbalik/crakit/internal/cli"
	"github.com/arifbalik/crakit/internal/exporter"
	"github.com/arifbalik/crakit/internal/triage"
)

const version = "0.2.25"

func usage() {
	fmt.Fprintf(os.Stderr, `crakit %s: EU CRA compliance, SBOM triage, CI ingest, and OTA appliance CLI

Usage:
  crakit init                       Generate ./secrets/ and render all config templates
  crakit setup [--domain cra.local] [--profiles ota,gitlab,sso] [--non-interactive] [--dry-run]
  crakit product add <slug> [--name "Display Name"]
  crakit logins                     Print service URLs, usernames, and generated passwords
  crakit doctor
  crakit check                      Run repo checks (shell, JSON, Compose, go vet/test, hygiene)
  crakit clean                      Remove built binary and rendered config files
  crakit render                     Render Traefik, Headscale, Authelia, and Grafana configs
  crakit bootstrap-tls              Mint local dev TLS certs from step-ca into ./secrets/tls/
  crakit bootstrap-dtrack           Rotate Dependency-Track default admin password
  crakit sign <subcommand>          Inspect and rotate OpenBao Transit signing keys (status|keys|show|rotate|config)
  crakit dossier <build|verify>     Build or offline-verify signed CRA Annex VII technical documentation dossiers
  crakit sbom check <sbom.json>     Validate SBOM JSON against CRA and BSI TR-03183-2 minimum requirements
  crakit bootstrap-oscrat           Bootstrap initial OSCRAT admin user and default organization/team
  crakit sync-oscrat                Sync Dependency-Track findings/VEX, hawkBit rollouts, or backup status into OSCRAT
  crakit serve                      Run triage-bridge + CI release ingest HTTP server (:8090)
  crakit exporter                   Run Prometheus metrics exporter (:9108)
  crakit render [tmpl] [out]        Render Grafana Service Hub dashboard JSON
  crakit vex <in.openvex> <out.cdx> Convert OpenVEX v0.2.0 to CycloneDX 1.5 VEX
  crakit version
`, version)
}

func repoRoot() string {
	if d := os.Getenv("CRAKIT_DIR"); d != "" {
		return d
	}
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(wd, "docker-compose.yml")); err == nil {
			return wd
		}
	}
	if _, err := os.Stat("/opt/crakit/docker-compose.yml"); err == nil {
		return "/opt/crakit"
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	root := repoRoot()

	var err error
	switch cmd {
	case "init":
		err = cli.RunInit(root)
	case "setup":
		err = cli.RunSetup(root, args)
	case "bootstrap-tls":
		err = cli.RunBootstrapTLS(root)
	case "bootstrap-dtrack":
		err = cli.RunBootstrapDTrack(root)
	case "sign":
		err = cli.RunSign(root, args, os.Stdout)
	case "dossier":
		err = cli.RunDossier(root, args, os.Stdout)
	case "sbom":
		err = cli.RunSBOM(args, os.Stdout)
	case "bootstrap-oscrat":
		err = cli.RunBootstrapOSCRAT(root)
	case "sync-oscrat":
		err = cli.RunSyncOSCRAT(root, args)
	case "product":
		if len(args) < 1 || args[0] != "add" {
			fmt.Fprintln(os.Stderr, "usage: crakit product add <slug> [--name \"Display Name\"]")
			os.Exit(2)
		}
		err = cli.RunProductAdd(root, args[1:])
	case "logins":
		err = cli.RunLogins(root, os.Stdout)
	case "doctor":
		os.Exit(cli.RunDoctor(root))
	case "check":
		err = cli.RunCheck(root)
	case "clean":
		err = cli.RunClean(root)
	case "serve":
		err = triage.Serve()
	case "exporter":
		err = exporter.Serve()
	case "health":
		target := "http://127.0.0.1:8090/health"
		if len(args) >= 1 {
			target = args[0]
		}
		c := &http.Client{Timeout: 3 * time.Second}
		resp, reqErr := c.Get(target)
		if reqErr != nil || resp.StatusCode >= 400 {
			os.Exit(1)
		}
		resp.Body.Close()
	case "render":
		if len(args) >= 1 {
			tmpl := args[0]
			out := filepath.Join(root, "config/grafana/provisioning/dashboards/crakit-overview.json")
			if len(args) >= 2 {
				out = args[1]
			}
			err = cli.RenderGrafanaHub(root, tmpl, out)
		} else {
			err = cli.RunRenderAll(root)
		}
	case "vex":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: crakit vex <input.openvex.json> <output.cdx.json>")
			os.Exit(2)
		}
		err = cli.ConvertOpenVEXToCDX(args[0], args[1])
	case "version", "-v", "--version":
		fmt.Println("crakit", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
