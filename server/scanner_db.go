package server

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Vulnerability databases of trivy and grype. Agent processes cannot download
// them (the egress firewall allows approved targets only), so the image bakes a
// copy (Dockerfile) and the server keeps a fresh one under <data>/scanner-db:
//
//   - <data>/scanner-db/<tool> is a symlink to a generation directory
//     <tool>.<UTC timestamp> (or <tool>.baked, copied from the image);
//   - every scannerDBRefreshInterval the server, which the firewall does not
//     filter, downloads a new generation, validates it and swaps the symlink in
//     one rename; a failed refresh keeps the current generation;
//   - agent processes get the paths and the "never download" switches through
//     their environment (scannerDBEnv), and cannot write there.

const (
	// bakedScannerDB is where the Dockerfile puts the baked databases.
	bakedScannerDB = "/opt/scanner-db"
	// scannerDBRefreshInterval is how old a generation may get before it is
	// downloaded again.
	scannerDBRefreshInterval = 24 * time.Hour
	// scannerDBFirstCheck delays the first freshness check after a start, so it
	// does not compete with the start itself.
	scannerDBFirstCheck = 2 * time.Minute
	// scannerDBTimeout bounds one download.
	scannerDBTimeout = 15 * time.Minute
	// genStamp is the time format of a generation directory name.
	genStamp = "20060102T150405Z"
)

// scannerDBTools are the tools whose database the server keeps.
var scannerDBTools = []string{"trivy", "grype"}

// scannerDBEnv is what an agent process needs to use the kept databases: their
// paths, and no update attempt (a scan never downloads). grype refuses a
// database older than its max age; it is set past the refresh interval so a
// few failed refreshes degrade freshness instead of breaking scans. trivy keeps
// its scan cache in memory: the database directory is read-only to agents.
func scannerDBEnv(dataDir string) map[string]string {
	base := filepath.Join(dataDir, "scanner-db")
	return map[string]string{
		"TRIVY_CACHE_DIR":                filepath.Join(base, "trivy"),
		"TRIVY_CACHE_BACKEND":            "memory",
		"TRIVY_SKIP_DB_UPDATE":           "true",
		"TRIVY_SKIP_JAVA_DB_UPDATE":      "true",
		"TRIVY_SKIP_VERSION_CHECK":       "true",
		"TRIVY_DISABLE_TELEMETRY":        "true",
		"GRYPE_DB_CACHE_DIR":             filepath.Join(base, "grype"),
		"GRYPE_DB_AUTO_UPDATE":           "false",
		"GRYPE_DB_MAX_ALLOWED_BUILT_AGE": "720h",
		"GRYPE_CHECK_FOR_APP_UPDATE":     "false",
		"SYFT_CHECK_FOR_APP_UPDATE":      "false",
	}
}

// ScannerDBEnvNames are the variables of scannerDBEnv, which cross to agent
// processes (execenv_unix.go).
var ScannerDBEnvNames = func() []string {
	var out []string
	for k := range scannerDBEnv("") {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}()

// StartScannerDB seeds the kept databases from the baked ones, exports the
// agent environment, and refreshes every scannerDBRefreshInterval until ctx
// ends.
func (m *Manager) StartScannerDB(ctx context.Context) {
	for k, v := range scannerDBEnv(m.dir) {
		_ = os.Setenv(k, v)
	}
	base := filepath.Join(m.dir, "scanner-db")
	if err := os.MkdirAll(base, 0o755); err != nil {
		log.Printf("[scanner-db] %v", err)
		return
	}
	_ = os.Chmod(base, 0o755)
	for _, tool := range scannerDBTools {
		if err := seedScannerDB(base, bakedScannerDB, tool); err != nil {
			log.Printf("[scanner-db] seed %s: %v", tool, err)
		}
	}
	go func() {
		wait := scannerDBFirstCheck
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			for _, tool := range scannerDBTools {
				if age, ok := generationAge(base, tool, time.Now()); ok && age < scannerDBRefreshInterval {
					continue
				}
				if err := refreshScannerDB(ctx, base, tool); err != nil {
					log.Printf("[scanner-db] refresh %s failed, keeping the current database: %v", tool, err)
				} else {
					log.Printf("[scanner-db] %s database refreshed", tool)
				}
			}
			wait = time.Hour // re-check hourly; a generation is refreshed once it is 24 h old
		}
	}()
}

// seedScannerDB links base/tool to a copy of the baked database when there is
// no generation yet.
func seedScannerDB(base, baked, tool string) error {
	link := filepath.Join(base, tool)
	if _, err := os.Lstat(link); err == nil {
		return nil
	}
	src := filepath.Join(baked, tool)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("no baked database at %s (the first refresh will download one)", src)
	}
	gen := filepath.Join(base, tool+".baked")
	_ = os.RemoveAll(gen)
	if err := copyTree(src, gen); err != nil {
		return err
	}
	return swapGeneration(base, tool, gen)
}

// generationAge is how old the current generation of tool is: from its name
// for a downloaded one; a baked one counts as stale.
func generationAge(base, tool string, now time.Time) (time.Duration, bool) {
	target, err := os.Readlink(filepath.Join(base, tool))
	if err != nil {
		return 0, false
	}
	stamp, ok := strings.CutPrefix(filepath.Base(target), tool+".")
	if !ok {
		return 0, false
	}
	t, err := time.Parse(genStamp, stamp)
	if err != nil {
		return 0, false
	}
	return now.Sub(t), true
}

// refreshScannerDB downloads a new generation of tool's database, validates it
// and swaps it in.
func refreshScannerDB(ctx context.Context, base, tool string) error {
	gen := filepath.Join(base, tool+"."+time.Now().UTC().Format(genStamp))
	if err := os.MkdirAll(gen, 0o755); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(gen)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, scannerDBTimeout)
	defer cancel()
	run := func(env []string, name string, args ...string) error {
		c := exec.CommandContext(ctx, name, args...)
		c.Env = append(scannerToolEnv(), env...)
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, lastLine(out))
		}
		return nil
	}
	switch tool {
	case "trivy":
		if err := run(nil, "trivy", "image", "--download-db-only", "--no-progress", "--cache-dir", gen); err != nil {
			return err
		}
		if fi, err := os.Stat(filepath.Join(gen, "db", "trivy.db")); err != nil || fi.Size() == 0 {
			return fmt.Errorf("the download left no trivy.db in %s", gen)
		}
	case "grype":
		env := []string{"GRYPE_DB_CACHE_DIR=" + gen}
		if err := run(env, "grype", "db", "update"); err != nil {
			return err
		}
		if err := run(env, "grype", "db", "status"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown scanner %q", tool)
	}
	if err := chmodTree(gen); err != nil {
		return err
	}
	if err := swapGeneration(base, tool, gen); err != nil {
		return err
	}
	ok = true
	return nil
}

// scannerToolEnv is the environment of the server's own refresh: the server's,
// without the agent switches that forbid updates.
func scannerToolEnv() []string {
	agent := scannerDBEnv("")
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, isAgentVar := agent[name]; !isAgentVar {
			out = append(out, kv)
		}
	}
	return out
}

// swapGeneration points base/tool at gen in one rename and removes the other
// generations of tool. A scan that has the old database open keeps reading it:
// removing a file does not end an open handle.
func swapGeneration(base, tool, gen string) error {
	link := filepath.Join(base, tool)
	tmp := link + ".link-tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Base(gen), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, tool+".") && name != filepath.Base(gen) && !strings.HasSuffix(name, ".link-tmp") {
			_ = os.RemoveAll(filepath.Join(base, name))
		}
	}
	return nil
}

// copyTree copies the regular files and directories of src to dst, readable
// by everyone.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

// chmodTree makes a generation readable, never writable, by agent processes.
func chmodTree(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(path, 0o755)
		}
		if d.Type().IsRegular() {
			return os.Chmod(path, 0o644)
		}
		return nil
	})
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return lines[len(lines)-1]
}
