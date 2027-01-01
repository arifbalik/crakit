package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/arifbalik/crakit/internal/compliance"
)

// RunDossier handles `crakit dossier build|verify`.
func RunDossier(root string, args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: crakit dossier <build|verify> [flags]")
	}
	switch args[0] {
	case "build":
		return runDossierBuild(root, args[1:], stdout)
	case "verify":
		return runDossierVerify(args[1:], stdout)
	default:
		return fmt.Errorf("unknown dossier subcommand %q (want build or verify)", args[0])
	}
}

func runDossierBuild(root string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("dossier build", flag.ContinueOnError)
	defaultState := filepath.Join(root, "data", "triage", "compliance")
	stateDir := fs.String("state-dir", defaultState, "Compliance state directory")
	product := fs.String("product", "", "Product slug")
	version := fs.String("version", "", "Product version")
	outPath := fs.String("out", "", "Output ZIP path")
	finalMode := fs.Bool("final", false, "Enforce fail-closed Annex V/VI statutory validation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*product) == "" || strings.TrimSpace(*version) == "" {
		return errors.New("--product and --version are required")
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = fmt.Sprintf("cra-annex-vii-dossier-%s-%s.zip", *product, *version)
	}
	store, err := compliance.NewStore(*stateDir)
	if err != nil {
		return err
	}
	zipBytes, manifest, err := compliance.BuildDossier(store, *product, *version, compliance.DossierOptions{
		Final: *finalMode,
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(dest, zipBytes, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s (%d bytes, %d files, final=%t, doc_issues=%d)\n",
		dest, len(zipBytes), len(manifest.Files), manifest.Final, len(manifest.DoCValidationIssues))
	return nil
}

func runDossierVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("dossier verify", flag.ContinueOnError)
	pubKeyPath := fs.String("pubkey", "", "Optional PEM public key path for signature verification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: crakit dossier verify [--pubkey pub.pem] <dossier.zip>")
	}
	zipBytes, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var pubPEM []byte
	if strings.TrimSpace(*pubKeyPath) != "" {
		pubPEM, err = os.ReadFile(*pubKeyPath)
		if err != nil {
			return err
		}
	}
	res := compliance.VerifyDossier(zipBytes, pubPEM)
	raw, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(raw))
	if !res.Valid {
		return fmt.Errorf("dossier verification failed (%d errors)", len(res.Errors))
	}
	return nil
}

// RunSBOM handles `crakit sbom check <sbom.json>`.
func RunSBOM(args []string, stdout io.Writer) error {
	if len(args) < 2 || args[0] != "check" {
		return errors.New("usage: crakit sbom check <sbom.json>")
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	rep := compliance.ValidateSBOMJSON(raw)
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if len(rep.Errors) > 0 {
		return fmt.Errorf("SBOM validation failed with %d errors", len(rep.Errors))
	}
	return nil
}
