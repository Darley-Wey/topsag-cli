package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultDirForGOOS(t *testing.T) {
	home := func() (string, error) { return "/home/alice", nil }
	cfg := func() (string, error) { return "/home/alice/AppData/Roaming", nil }

	gotDarwin := defaultDirForGOOS("darwin", func(string) string { return "" }, home, cfg)
	if gotDarwin != filepath.Join("/home/alice", "Library", "Logs", "topsag-cli") {
		t.Fatalf("darwin dir = %q", gotDarwin)
	}

	gotLinuxDefault := defaultDirForGOOS("linux", func(string) string { return "" }, home, cfg)
	if gotLinuxDefault != filepath.Join("/home/alice", ".local", "state", "topsag-cli") {
		t.Fatalf("linux default dir = %q", gotLinuxDefault)
	}

	gotLinuxXDG := defaultDirForGOOS("linux", func(k string) string {
		if k == "XDG_STATE_HOME" {
			return "/var/state"
		}
		return ""
	}, home, cfg)
	if gotLinuxXDG != filepath.Join("/var/state", "topsag-cli") {
		t.Fatalf("linux xdg dir = %q", gotLinuxXDG)
	}

	gotWin := defaultDirForGOOS("windows", func(k string) string {
		if k == "LOCALAPPDATA" {
			return `C:\Users\alice\AppData\Local`
		}
		return ""
	}, home, cfg)
	if gotWin != filepath.Join(`C:\Users\alice\AppData\Local`, "topsag-cli", "logs") {
		t.Fatalf("windows dir = %q", gotWin)
	}
}

func TestParseLevelAndFormat(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    slog.Level
		enabled bool
	}{
		{"debug", slog.LevelDebug, true},
		{"INFO", slog.LevelInfo, true},
		{"warn", slog.LevelWarn, true},
		{"error", slog.LevelError, true},
		{"off", slog.LevelError, false},
	} {
		lvl, enabled, err := ParseLevel(tc.in)
		if err != nil || lvl != tc.want || enabled != tc.enabled {
			t.Fatalf("ParseLevel(%q) = (%v, %v, %v)", tc.in, lvl, enabled, err)
		}
	}
	if _, _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("accepted invalid level")
	}
	for _, f := range []string{"text", "JSON"} {
		if _, err := NormalizeFormat(f); err != nil {
			t.Fatalf("NormalizeFormat(%q): %v", f, err)
		}
	}
	if _, err := NormalizeFormat("xml"); err == nil {
		t.Fatal("accepted invalid format")
	}
}

func TestLazyDailyFileCreationPermissionsAndRollover(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	var mu sync.Mutex
	cur := time.Date(2026, 12, 3, 23, 59, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	h, err := Setup(Options{
		Level:   "warn",
		Format:  "text",
		Dir:     dir,
		MaxDays: 7,
		Now:     nowFn,
		RunID:   "deadbeef",
		PID:     42,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Info below warn level must not create directory or empty file.
	h.Logger().Info("ignored info event")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected lazy directory creation, stat err = %v", err)
	}

	// First warn creates day-1 log file with 0600 permissions.
	h.Logger().Warn("first warning", "step", "day1")
	day1 := DailyFilePath(dir, cur)
	info, err := os.Stat(day1)
	if err != nil {
		t.Fatalf("expected day1 log file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	// Roll past midnight and log again -> new day file created.
	mu.Lock()
	cur = time.Date(2026, 12, 4, 0, 1, 0, 0, time.UTC)
	mu.Unlock()
	h.Logger().Error("next day error", "step", "day2")

	day2 := DailyFilePath(dir, cur)
	b1, err := os.ReadFile(day1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(day2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b1), "first warning") || !strings.Contains(string(b1), "pid=42") || !strings.Contains(string(b1), "run=deadbeef") {
		t.Fatalf("unexpected day1 content: %s", string(b1))
	}
	if !strings.Contains(string(b2), "next day error") {
		t.Fatalf("unexpected day2 content: %s", string(b2))
	}
}

func TestAutoCleanupOnlyDeletesExpiredManagedFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	oldFile := filepath.Join(dir, "topsag-2026-12-01.log")
	edgeKeep := filepath.Join(dir, "topsag-2026-12-03.log")
	recentFile := filepath.Join(dir, "topsag-2026-12-09.log")
	unrelated := filepath.Join(dir, "other-app.log")
	for _, p := range []string{oldFile, edgeKeep, recentFile, unrelated} {
		if err := os.WriteFile(p, []byte("existing\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	h, err := Setup(Options{
		Level:   "info",
		Dir:     dir,
		MaxDays: 7,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Logger().Info("trigger cleanup")
	defer h.Close()

	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatal("expected expired daily file to be removed")
	}
	for _, keep := range []string{edgeKeep, recentFile, unrelated, DailyFilePath(dir, now)} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("expected file to remain: %s (%v)", keep, err)
		}
	}
	now = now.AddDate(0, 0, 1)
	h.Logger().Info("trigger cleanup after rollover")
	if _, err := os.Stat(edgeKeep); !os.IsNotExist(err) {
		t.Fatalf("the same writer should remove newly expired logs at rollover: %v", err)
	}
}

func TestExplicitLogFileFailsFastAndDoesNotCleanupDir(t *testing.T) {
	dir := t.TempDir()
	// Make a file blocking parent directory creation so explicit open fails.
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(Options{Level: "debug", File: filepath.Join(blocker, "out.log")}); err == nil {
		t.Fatal("expected explicit invalid log file to fail fast")
	}

	// Managed dir failure degrades gracefully without returning error.
	var onErrCalled bool
	h, err := Setup(Options{
		Level:   "info",
		Dir:     filepath.Join(blocker, "sub"),
		MaxDays: 7,
		OnFileError: func(error) {
			onErrCalled = true
		},
	})
	if err != nil {
		t.Fatalf("managed dir setup should not fail: %v", err)
	}
	h.Logger().Warn("should degrade gracefully")
	_ = h.Close()
	if !onErrCalled {
		t.Fatal("expected OnFileError callback on managed dir write failure")
	}

	// Explicit file must not trigger auto-cleanup of sibling daily files.
	sibling := filepath.Join(dir, "topsag-2020-01-01.log")
	if err := os.WriteFile(sibling, []byte("keep\n"), 0600); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(dir, "custom.log")
	h2, err := Setup(Options{Level: "info", File: custom, MaxDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	h2.Logger().Info("hello explicit")
	_ = h2.Close()
	if _, err := os.Stat(sibling); err != nil {
		t.Fatal("explicit log file should never delete sibling files")
	}
}

func TestPauseStderrAndJSONRedaction(t *testing.T) {
	dir := t.TempDir()
	var stderr bytes.Buffer
	h, err := Setup(Options{
		Level:        "debug",
		Format:       "json",
		Dir:          dir,
		MaxDays:      7,
		Stderr:       true,
		StderrWriter: &stderr,
		Now:          func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	child := h.Logger().With("component", "test")
	child.Info("before raw",
		"password", "hunter2",
		"token", "tok-secret-123",
		"sCode", "enc-secret",
		"captcha", "9876",
		"command", "mysql -pSuperSecret",
		"token_rotated", true,
		"password_source", "keyring",
		"command_bytes", 19,
		"err", fmt.Errorf("remote detail private-marker: %w", context.DeadlineExceeded),
	)

	h.PauseStderr(true)
	child.Warn("during raw tty", "step", "heartbeat")
	h.PauseStderr(false)
	child.Info("after raw")

	fileData, err := os.ReadFile(h.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	fileText := string(fileData)
	stderrText := stderr.String()

	// File gets all 3 records; stderr misses "during raw tty".
	if !strings.Contains(fileText, "during raw tty") {
		t.Fatalf("expected file to receive log during raw tty: %s", fileText)
	}
	if strings.Contains(stderrText, "during raw tty") {
		t.Fatalf("stderr should be paused during raw tty: %s", stderrText)
	}
	if !strings.Contains(stderrText, "before raw") || !strings.Contains(stderrText, "after raw") {
		t.Fatalf("stderr missing before/after logs: %s", stderrText)
	}

	// Verify strict redaction and safe metadata retention in JSON output.
	for _, secret := range []string{"hunter2", "tok-secret-123", "enc-secret", "9876", "SuperSecret", "private-marker"} {
		if strings.Contains(fileText, secret) || strings.Contains(stderrText, secret) {
			t.Fatalf("secret %q leaked into logs", secret)
		}
	}
	firstLine := strings.Split(strings.TrimSpace(fileText), "\n")[0]
	var rec map[string]any
	if err := json.Unmarshal([]byte(firstLine), &rec); err != nil {
		t.Fatalf("invalid json log: %v (%s)", err, firstLine)
	}
	for _, key := range []string{"password", "token", "sCode", "captcha", "command"} {
		if rec[key] != "[REDACTED]" {
			t.Fatalf("expected %s to be [REDACTED], got %v", key, rec[key])
		}
	}
	if rec["err"] != "timeout" {
		t.Fatalf("expected safe error category, got %v", rec["err"])
	}
	if rec["token_rotated"] != true || rec["password_source"] != "keyring" || rec["command_bytes"] != float64(19) {
		t.Fatalf("safe metadata keys were altered: %+v", rec)
	}
}

func TestFilesHelpersReadFollowClear(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	p := DailyFilePath(dir, now)
	content := "line1\nline2\nline3\nline4\nline5\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	lines, err := ReadLastLines(p, 2)
	if err != nil || len(lines) != 2 || lines[0] != "line4" || lines[1] != "line5" {
		t.Fatalf("ReadLastLines(2) = %v, %v", lines, err)
	}
	all, err := ReadLastLines(p, 0)
	if err != nil || len(all) != 5 {
		t.Fatalf("ReadLastLines(0) = %v, %v", all, err)
	}

	// FollowFile reads initial lines + appended lines, then stops on cancel.
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	var outMu sync.Mutex
	safeOut := &lockedWriter{mu: &outMu, w: &out}

	done := make(chan error, 1)
	go func() {
		done <- FollowFile(ctx, p, 1, safeOut, 20*time.Millisecond)
	}()

	time.Sleep(50 * time.Millisecond)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line6\n")
	_ = f.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		outMu.Lock()
		got := out.String()
		outMu.Unlock()
		if strings.Contains(got, "line5") && strings.Contains(got, "line6") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("FollowFile err: %v", err)
	}
	outMu.Lock()
	got := out.String()
	outMu.Unlock()
	if !strings.Contains(got, "line5") || !strings.Contains(got, "line6") {
		t.Fatalf("FollowFile output = %q", got)
	}

	// ClearDailyFiles removes only managed files.
	unrelated := filepath.Join(dir, "keep.txt")
	_ = os.WriteFile(unrelated, []byte("ok"), 0600)
	removed, err := ClearDailyFiles(dir, 0, now)
	if err != nil || removed != 1 {
		t.Fatalf("ClearDailyFiles = (%d, %v)", removed, err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("unrelated file was deleted")
	}
}

func TestFollowDailyFileSwitchesAfterMidnight(t *testing.T) {
	dir := t.TempDir()
	before := time.Date(2026, 12, 3, 23, 59, 59, 0, time.UTC)
	after := before.Add(time.Second)
	for day, content := range map[time.Time]string{
		before: "skip old line\nlast line before midnight\n",
		after:  "first line after midnight\nsecond line after midnight\n",
	} {
		if err := os.WriteFile(DailyFilePath(dir, day), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tick := 0
	now := func() time.Time {
		tick++
		if tick == 1 {
			return before
		}
		if tick == 3 {
			cancel()
		}
		return after
	}
	var out bytes.Buffer
	if err := FollowDailyFile(ctx, dir, now, 1, &out, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if want := "last line before midnight\nfirst line after midnight\nsecond line after midnight\n"; out.String() != want {
		t.Fatalf("follow output = %q, want %q", out.String(), want)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestManagedWriterAfterClear(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	h, err := Setup(Options{Dir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	h.Logger().Warn("before clearing")
	if removed, err := ClearDailyFiles(dir, 0, now); err != nil || removed != 1 {
		t.Fatalf("clear active daily log: removed=%d, err=%v", removed, err)
	}
	h.Logger().Warn("after clearing")
	data, err := os.ReadFile(h.FilePath())
	if err != nil || !strings.Contains(string(data), "after clearing") || strings.Contains(string(data), "before clearing") {
		t.Fatalf("recreated log = %q, %v", data, err)
	}
}

func TestFollowReadsReplacementFromStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daily.log")
	if err := os.WriteFile(path, []byte("old record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	position, err := writeInitialLines(path, 1, &out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	replacement := "first replacement record\nsecond replacement record\n"
	if err := os.WriteFile(path, []byte(replacement), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyAppended(path, position, &out); err != nil {
		t.Fatal(err)
	}
	if want := "old record\n" + replacement; out.String() != want {
		t.Fatalf("follow output = %q, want %q", out.String(), want)
	}
}

func TestExplicitWriterFollowsReplacementAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "explicit.log")
	var reported []error
	h, err := Setup(Options{File: path, OnFileError: func(err error) {
		reported = append(reported, err)
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	h.Logger().Warn("before rotation")
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	h.PauseStderr(true)
	h.Logger().Warn("unsaved in raw mode")
	if len(reported) != 0 {
		t.Fatal("warning was printed during raw mode")
	}
	h.PauseStderr(false)
	if len(reported) != 1 {
		t.Fatalf("warnings after raw mode: %v", reported)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.Logger().Warn("after rotation")
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "after rotation") || strings.Contains(string(data), "before rotation") {
		t.Fatalf("rotated log = %q, %v", data, err)
	}
}

func TestLogWriterRejectsExistingSharedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.log")
	if err := os.WriteFile(path, []byte("previous content"), 0644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if h, err := Setup(Options{File: path}); err == nil {
		_ = h.Close()
		t.Fatal("accepted an existing log without private permissions")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "previous content" {
		t.Fatalf("existing log changed: %q, %v", got, err)
	}
}
