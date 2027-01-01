package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mkzhou1991/micro-ops/internal/backup"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "micromgrctl - MicroOps platform backup restore utility")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  micromgrctl restore --backup <file.mobk> --passphrase <pass|env:VAR> \\")
	fmt.Fprintln(w, "      --database-url <NEW_EMPTY_DB_URL> --data-dir <NEW_DIR> \\")
	fmt.Fprintln(w, "      [--vm-url <NEW_VM_URL>] [--prometheus-dir <NEW_EMPTY_PROM_DIR>] --yes")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "restore refuses to run without --yes. The target database must already exist and")
	fmt.Fprintln(w, "be empty (no config/jobs/audit/ai schema and no user relations). --data-dir receives")
	fmt.Fprintln(w, "pki/ca.crt, pki/ca.key, keys/master.key and anchors/latest.json (0600); differing")
	fmt.Fprintln(w, "existing key/CA files are never overwritten. VictoriaMetrics backups import via")
	fmt.Fprintln(w, "--vm-url; Prometheus backups are unpacked into an empty --prometheus-dir.")
	fmt.Fprintln(w, "When the matching option is omitted, metrics restoration is skipped and reported.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Use --passphrase env:MICROMGR_BACKUP_PASSPHRASE to read the passphrase from the environment.")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "restore":
		return runRestore(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func resolvePassphrase(spec string) ([]byte, error) {
	if spec == "" {
		return nil, errors.New("--passphrase is required")
	}
	if strings.HasPrefix(spec, "env:") {
		name := strings.TrimPrefix(spec, "env:")
		if name == "" {
			return nil, errors.New("--passphrase env: requires a variable name")
		}
		value := os.Getenv(name)
		if value == "" {
			return nil, fmt.Errorf("environment variable %s is empty", name)
		}
		return []byte(value), nil
	}
	return []byte(spec), nil
}

func runRestore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	backupPath := fs.String("backup", "", "path to the .mobk backup file")
	passSpec := fs.String("passphrase", "", "backup passphrase or env:VARIABLE")
	databaseURL := fs.String("database-url", "", "connection URL of an existing, empty target database")
	dataDir := fs.String("data-dir", "", "new data directory for pki/keys/anchors")
	vmURL := fs.String("vm-url", "", "optional new VictoriaMetrics base URL for native import")
	promDir := fs.String("prometheus-dir", "", "optional new/empty Prometheus data directory for TSDB snapshot extraction")
	promUID := fs.Int("prometheus-uid", 65534, "owner UID for extracted Prometheus data (official image runs as nobody: 65534)")
	promGID := fs.Int("prometheus-gid", 65534, "owner GID for extracted Prometheus data (official image runs as nobody: 65534)")
	yes := fs.Bool("yes", false, "confirm the restore (required)")
	fs.Usage = func() { usage(stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if !*yes {
		fmt.Fprintln(stderr, "refusing to restore without --yes")
		return 1
	}
	var missing []string
	if strings.TrimSpace(*backupPath) == "" {
		missing = append(missing, "--backup")
	}
	if strings.TrimSpace(*passSpec) == "" {
		missing = append(missing, "--passphrase")
	}
	if strings.TrimSpace(*databaseURL) == "" {
		missing = append(missing, "--database-url")
	}
	if strings.TrimSpace(*dataDir) == "" {
		missing = append(missing, "--data-dir")
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "missing required flags: %s\n", strings.Join(missing, ", "))
		return 2
	}
	passphrase, err := resolvePassphrase(*passSpec)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	defer func() {
		for i := range passphrase {
			passphrase[i] = 0
		}
	}()
	*passSpec = ""

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := backup.RestoreToNewEnvironment(ctx, backup.RestoreOptions{
		BackupPath:    *backupPath,
		Passphrase:    passphrase,
		DatabaseURL:   *databaseURL,
		DataDir:       *dataDir,
		VMURL:         *vmURL,
		PrometheusDir: *promDir,
		PrometheusUID: *promUID,
		PrometheusGID: *promGID,
	})
	if res != nil {
		fmt.Fprintln(stdout, "Restore steps:")
		for _, step := range res.Steps {
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", step.Status, step.Name, step.Detail)
		}
		fmt.Fprintln(stdout, "")
		fmt.Fprintf(stdout, "Status: %s\n", res.Status)
		if res.Audit != nil {
			fmt.Fprintf(stdout, "Audit chain: valid=%t checked=%d head_seq=%d\n",
				res.Audit.Valid, res.Audit.Checked, res.Audit.HeadSeq)
		}
		if res.Counts != nil {
			fmt.Fprintf(stdout, "Database counts: users=%d hosts=%d agent_certs=%d jobs=%d audit_events=%d schema_migrations=%d\n",
				res.Counts["config.users"], res.Counts["config.hosts"], res.Counts["config.agent_certs"],
				res.Counts["jobs.jobs"], res.Counts["audit.audit_events"], res.Counts["public.schema_migrations"])
		}
		if res.VMImport != "" {
			fmt.Fprintf(stdout, "VictoriaMetrics import: %s\n", res.VMImport)
		}
		if res.Notes != "" {
			fmt.Fprintf(stdout, "Notes: %s\n", res.Notes)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "restore failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Restore completed successfully.")
	return 0
}
