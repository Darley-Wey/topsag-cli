package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "topsag-cli-test-logs-*")
	if err != nil {
		panic(err)
	}
	// Isolate platform defaults as well, for tests that clear TOPSAG_LOG_DIR.
	for _, key := range []string{"TOPSAG_LOG_DIR", "XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE"} {
		if err := os.Setenv(key, dir); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func clearLogEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"TOPSAG_LOG_LEVEL", "TOPSAG_LOG_FORMAT", "TOPSAG_LOG_DIR",
		"TOPSAG_LOG_FILE", "TOPSAG_LOG_MAX_DAYS", "TOPSAG_LOG_STDERR",
	} {
		t.Setenv(k, "")
	}
}

func TestDefaultWarnLevelLazyFileAndErrorCapture(t *testing.T) {
	clearLogEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	logDir := filepath.Join(t.TempDir(), "logs")
	t.Setenv("TOPSAG_LOG_DIR", logDir)

	// Successful command at default warn level must not create an empty log file.
	if _, _, err := runCLI("--config", cfgPath, "config", "show"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logDir); !os.IsNotExist(err) {
		t.Fatalf("expected no log dir on clean warn-level run, got stat err=%v", err)
	}

	// Failing command records an error in today's daily log file.
	if _, _, err := runCLI("--config", cfgPath, "assets"); err == nil {
		t.Fatal("expected missing config error")
	}
	files, err := logging.ListDailyFiles(logDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("expected 1 daily log file, got %d (err=%v)", len(files), err)
	}
	content, err := os.ReadFile(files[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "level=ERROR") || !strings.Contains(string(content), "command failed") {
		t.Fatalf("unexpected error log content:\n%s", string(content))
	}
}

func TestLogConfigurationPrecedenceCLIEnvConfig(t *testing.T) {
	clearLogEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	cfgDir := filepath.Join(t.TempDir(), "cfg-logs")
	envDir := filepath.Join(t.TempDir(), "env-logs")
	cliFile := filepath.Join(t.TempDir(), "cli.log")

	// Layer 1: config.toml
	for _, pair := range [][2]string{
		{"log_level", "info"},
		{"log_format", "json"},
		{"log_dir", cfgDir},
		{"log_max_days", "3"},
	} {
		if _, _, err := runCLI("--config", cfgPath, "config", "set", pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	out, _, err := runCLI("--config", cfgPath, "logs", "path", "--dir")
	if err != nil || strings.TrimSpace(out) != cfgDir {
		t.Fatalf("expected config log_dir %q, got %q (err=%v)", cfgDir, out, err)
	}

	// Layer 2: environment overrides config.toml
	t.Setenv("TOPSAG_LOG_DIR", envDir)
	t.Setenv("TOPSAG_LOG_LEVEL", "warn")
	out, _, err = runCLI("--config", cfgPath, "logs", "path", "--dir")
	if err != nil || strings.TrimSpace(out) != envDir {
		t.Fatalf("expected env log_dir %q, got %q (err=%v)", envDir, out, err)
	}

	// Layer 3: CLI flags override env & config.toml
	out, stderr, err := runCLI(
		"--config", cfgPath,
		"--log-level", "debug",
		"--log-format", "text",
		"--log-file", cliFile,
		"--log-stderr",
		"config", "path",
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != cfgPath {
		t.Fatalf("stdout polluted: %q", out)
	}
	if !strings.Contains(stderr, "level=INFO") || !strings.Contains(stderr, "command start") {
		t.Fatalf("expected text logs on stderr, got:\n%s", stderr)
	}
	data, err := os.ReadFile(cliFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "command completed") {
		t.Fatalf("expected logs in explicit --log-file, got:\n%s", string(data))
	}
}

func TestDebugJSONLogsDoNotPolluteAssetsJSONAndRedactSecrets(t *testing.T) {
	clearLogEnv(t)
	logFile := filepath.Join(t.TempDir(), "debug.log")
	cfgPath := filepath.Join(t.TempDir(), "config.toml")

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mgt/login/imgCodeStatus":
			fmt.Fprint(w, `{"status":200,"data":false}`)
		case "/mgt/login/userNameAndPwdAuth":
			info := topsag.Encrypt(`{"userName":"alice","userId":"42","companyAlias":"default"}`)
			fmt.Fprintf(w, `{"status":200,"data":{"token":"tok-super-secret","userInfo":%q}}`, info)
		case "/mgt/asset/listOfOperational":
			fmt.Fprint(w, `{"status":200,"data":{"list":[{"_id":"a1","assetName":"10e0e0e1-web-prod","assetIp":"192.0.2.10","account":[{"_id":"acc1","account":"ops","protocol":"SSH","authType":0}],"protocols":[{"name":"SSH","port":"22"}]}]}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()

	t.Setenv("TOPSAG_PASSWORD", "MySecretPassword!99")
	out, stderr, err := runCLI(
		"--config", cfgPath,
		"--url", s.URL,
		"--username", "alice",
		"--no-store",
		"--log-level", "debug",
		"--log-format", "json",
		"--log-file", logFile,
		"--log-stderr",
		"assets", "--json",
	)
	if err != nil {
		t.Fatalf("assets failed: %v\nstderr:\n%s", err, stderr)
	}

	// stdout must remain pure valid JSON array of assets.
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 || rows[0]["name"] != "web-prod" {
		t.Fatalf("stdout is not clean JSON: %q (err=%v)", out, err)
	}

	// stderr and logFile must contain valid JSON log lines and zero secrets.
	fileBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string]string{"stderr": stderr, "file": string(fileBytes)} {
		for _, secret := range []string{"MySecretPassword!99", "tok-super-secret"} {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %s:\n%s", secret, name, blob)
			}
		}
		lines := strings.Split(strings.TrimSpace(blob), "\n")
		if len(lines) < 3 {
			t.Fatalf("expected multiple JSON log lines in %s, got %d", name, len(lines))
		}
		var first map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
			t.Fatalf("invalid JSON line in %s: %v (%s)", name, err, lines[0])
		}
	}
}

func TestLogsSubcommandsPathShowTailClear(t *testing.T) {
	clearLogEnv(t)
	logDir := filepath.Join(t.TempDir(), "logs")
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	t.Setenv("TOPSAG_LOG_DIR", logDir)

	// Path before any log exists.
	out, _, err := runCLI("--config", cfgPath, "logs", "path")
	if err != nil || !strings.HasPrefix(filepath.Base(strings.TrimSpace(out)), "topsag-") {
		t.Fatalf("logs path: %q %v", out, err)
	}
	dirOut, _, err := runCLI("--config", cfgPath, "logs", "path", "--dir")
	if err != nil || strings.TrimSpace(dirOut) != logDir {
		t.Fatalf("logs path --dir: %q %v", dirOut, err)
	}

	// Show when no logs exist yet must succeed cleanly and not create files.
	out, stderr, err := runCLI("--config", cfgPath, "logs", "show")
	if err != nil || out != "" || !strings.Contains(stderr, "No log file found") {
		t.Fatalf("logs show empty: out=%q stderr=%q err=%v", out, stderr, err)
	}
	if _, err := os.Stat(logDir); !os.IsNotExist(err) {
		t.Fatal("logs show created log dir unexpectedly")
	}

	// Seed two daily log files and one unrelated file.
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldDate := time.Now().AddDate(0, 0, -10).Format("2006-01-02")
	todayPath := logging.DailyFilePath(logDir, time.Now())
	oldPath := filepath.Join(logDir, "topsag-"+oldDate+".log")
	unrelated := filepath.Join(logDir, "notes.txt")
	_ = os.WriteFile(oldPath, []byte("old-1\nold-2\n"), 0600)
	_ = os.WriteFile(todayPath, []byte("today-1\ntoday-2\ntoday-3\n"), 0600)
	_ = os.WriteFile(unrelated, []byte("keep\n"), 0600)

	// logs show -n 2 reads latest file's last 2 lines.
	out, stderr, err = runCLI("--config", cfgPath, "logs", "show", "-n", "2")
	if err != nil || strings.TrimSpace(out) != "today-2\ntoday-3" || !strings.Contains(stderr, todayPath) {
		t.Fatalf("logs show -n 2: out=%q stderr=%q err=%v", out, stderr, err)
	}

	// logs show --date reads the specific day.
	out, _, err = runCLI("--config", cfgPath, "logs", "show", "--date", oldDate, "--all")
	if err != nil || strings.TrimSpace(out) != "old-1\nold-2" {
		t.Fatalf("logs show --date: out=%q err=%v", out, err)
	}

	// logs tail --no-follow prints trailing lines and exits.
	out, _, err = runCLI("--config", cfgPath, "logs", "tail", "-n", "1", "--no-follow")
	if err != nil || strings.TrimSpace(out) != "today-3" {
		t.Fatalf("logs tail --no-follow: out=%q err=%v", out, err)
	}

	// logs tail (live follow) streams newly appended line and exits cleanly on cancel.
	ctx, cancel := context.WithCancel(context.Background())
	cmd := New("test")
	var tailBuf bytes.Buffer
	var tailMu sync.Mutex
	cmd.SetArgs([]string{"--config", cfgPath, "logs", "tail", "-n", "1"})
	cmd.SetOut(&syncBuffer{mu: &tailMu, buf: &tailBuf})
	cmd.SetErr(&bytes.Buffer{})
	done := make(chan error, 1)
	go func() {
		done <- cmd.ExecuteContext(ctx)
	}()
	time.Sleep(100 * time.Millisecond)
	f, err := os.OpenFile(todayPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("today-live-4\n")
	_ = f.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tailMu.Lock()
		got := tailBuf.String()
		tailMu.Unlock()
		if strings.Contains(got, "today-live-4") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("logs tail live err: %v", err)
	}
	tailMu.Lock()
	liveOut := tailBuf.String()
	tailMu.Unlock()
	if !strings.Contains(liveOut, "today-3") || !strings.Contains(liveOut, "today-live-4") {
		t.Fatalf("logs tail live output = %q", liveOut)
	}

	// logs clear refuses --log-file.
	if _, _, err := runCLI("--config", cfgPath, "--log-file", todayPath, "logs", "clear"); err == nil {
		t.Fatal("expected logs clear to reject --log-file")
	}

	// logs clear --before-days 7 removes only oldPath.
	out, _, err = runCLI("--config", cfgPath, "logs", "clear", "--before-days", "7")
	if err != nil || !strings.Contains(out, "Removed 1 log file(s)") {
		t.Fatalf("logs clear --before-days 7: %q %v", out, err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatal("expected oldPath removed")
	}
	if _, err := os.Stat(todayPath); err != nil {
		t.Fatal("expected todayPath preserved")
	}

	// logs clear removes remaining managed files and leaves no empty file behind.
	out, _, err = runCLI("--config", cfgPath, "logs", "clear")
	if err != nil || !strings.Contains(out, "Removed 1 log file(s)") {
		t.Fatalf("logs clear all: %q %v", out, err)
	}
	remaining, err := logging.ListDailyFiles(logDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining managed log files, got %v (err=%v)", remaining, err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("unrelated file was deleted by logs clear")
	}
}

func TestLogsRefuseInvalidConfig(t *testing.T) {
	clearLogEnv(t)
	fallbackDir := t.TempDir()
	t.Setenv("TOPSAG_LOG_DIR", fallbackDir)
	fallback := logging.DailyFilePath(fallbackDir, time.Now())
	if err := os.WriteFile(fallback, []byte("keep this log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	cfg := config.Defaults()
	cfg.LogDir = t.TempDir()
	cfg.Hosts = []config.Host{{Name: "duplicate"}, {Name: "duplicate"}}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"show", "clear"} {
		out, _, err := runCLI("--config", cfgPath, "logs", sub)
		if err == nil || !strings.Contains(err.Error(), "duplicate host alias") || out != "" {
			t.Fatalf("logs %s: out=%q err=%v", sub, out, err)
		}
	}
	if _, err := os.Stat(fallback); err != nil {
		t.Fatalf("fallback log was not preserved: %v", err)
	}
}

func TestLogsShowAllReportsSizeLimit(t *testing.T) {
	clearLogEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "large.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, (16<<20)+1); err != nil {
		t.Fatal(err)
	}
	out, _, err := runCLI("--config", filepath.Join(dir, "config.toml"), "--log-file", path, "logs", "show", "--all")
	if err == nil || !strings.Contains(err.Error(), "16 MiB") || !strings.Contains(err.Error(), "read the complete log") || out != "" {
		t.Fatalf("logs show --all: output length=%d err=%v", len(out), err)
	}
}

func TestConfigGetAndSetLogKeysThroughCLI(t *testing.T) {
	clearLogEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if _, _, err := runCLI("--config", cfgPath, "config", "set", "log_level", "debug"); err != nil {
		t.Fatal(err)
	}
	out, _, err := runCLI("--config", cfgPath, "config", "get", "log_level")
	if err != nil || strings.TrimSpace(out) != "debug" {
		t.Fatalf("config get log_level: %q %v", out, err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil || cfg.LogLevel != "debug" {
		t.Fatalf("config load: %+v %v", cfg, err)
	}
}

type syncBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
