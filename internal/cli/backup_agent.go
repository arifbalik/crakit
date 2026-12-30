package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/arifbalik/crakit/internal/backupagent"
)

func RunBackupAgent(root string, args []string) error {
	fs := flag.NewFlagSet("backup-agent", flag.ContinueOnError)
	rootFlag := fs.String("root", root, "crakit repository root directory")
	socketFlag := fs.String("socket", "", "Unix domain socket path (default <root>/data/run/backup-agent.sock)")
	tokenFile := fs.String("token-file", "", "Path to shared agent token file (default <root>/secrets/backup-agent.token)")
	envFile := fs.String("backup-env", backupagent.DefaultBackupEnvFile, "Path to backup.env file")
	timerFile := fs.String("timer-file", backupagent.DefaultTimerFile, "Path to crakit-backup.timer unit file")
	allowLocal := fs.Bool("allow-local-dev", false, "Pass --allow-local-dev to host/backup.sh (dev/testing only)")
	socketGID := fs.Int("socket-gid", 1000, "Group ID granted read/write access on the Unix socket when running as root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	resolvedRoot := strings.TrimSpace(*rootFlag)
	if resolvedRoot == "" {
		resolvedRoot = root
	}
	sock := strings.TrimSpace(*socketFlag)
	if sock == "" {
		sock = filepath.Join(resolvedRoot, "data", "run", "backup-agent.sock")
	}
	tf := strings.TrimSpace(*tokenFile)
	if tf == "" {
		tf = filepath.Join(resolvedRoot, "secrets", "backup-agent.token")
	}
	rawTok, err := os.ReadFile(tf)
	if err != nil {
		return fmt.Errorf("read backup agent token file %s: %w", tf, err)
	}
	tok := strings.TrimSpace(string(rawTok))
	if tok == "" {
		return errors.New("backup agent token file is empty")
	}

	return backupagent.Serve(backupagent.Config{
		RootDir:       resolvedRoot,
		SocketPath:    sock,
		Token:         tok,
		BackupEnvFile: strings.TrimSpace(*envFile),
		TimerFile:     strings.TrimSpace(*timerFile),
		LogDir:        filepath.Join(resolvedRoot, "data", "backup-agent"),
		AllowLocalDev: *allowLocal,
		SocketGID:     *socketGID,
	})
}
