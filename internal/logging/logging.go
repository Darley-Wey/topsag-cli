package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultLevel   = "warn"
	DefaultFormat  = "text"
	DefaultMaxDays = 7
	MaxDaysLimit   = 365

	dailyFilePrefix = "topsag-"
	dailyFileSuffix = ".log"
	dailyDateLayout = "2006-01-02"
)

// Options configures the logger created by Setup.
type Options struct {
	Level        string
	Format       string
	Dir          string
	File         string // explicit single file override; disables daily naming and auto-cleanup
	MaxDays      int    // 0 disables auto-cleanup
	Stderr       bool
	StderrWriter io.Writer
	OnFileError  func(error)
	Now          func() time.Time
	RunID        string
	PID          int
}

// Handle manages a configured slog.Logger and its underlying file sink.
type Handle struct {
	logger           *slog.Logger
	writer           *dailyFileWriter
	stderrPaused     *atomic.Bool
	dir              string
	explicitFile     string
	stderrEnabled    bool
	enabled          bool
	now              func() time.Time
	fileErrorMu      sync.Mutex
	pendingFileError error
	onFileError      func(error)
}

// Discard returns a no-op logger safe to use when logging is disabled or uninitialized.
func Discard() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// NormalizeLevel validates and canonicalizes a log level string.
func NormalizeLevel(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug", "info", "warn", "error", "off":
		return strings.ToLower(strings.TrimSpace(s)), nil
	default:
		return "", fmt.Errorf("invalid log level %q (expected debug, info, warn, error, or off)", s)
	}
}

// ParseLevel converts a level string into an slog.Level and enabled flag.
func ParseLevel(s string) (slog.Level, bool, error) {
	norm, err := NormalizeLevel(s)
	if err != nil {
		return slog.LevelWarn, false, err
	}
	switch norm {
	case "debug":
		return slog.LevelDebug, true, nil
	case "info":
		return slog.LevelInfo, true, nil
	case "warn":
		return slog.LevelWarn, true, nil
	case "error":
		return slog.LevelError, true, nil
	case "off":
		return slog.LevelError, false, nil
	default:
		return slog.LevelWarn, false, fmt.Errorf("invalid log level %q", s)
	}
}

// NormalizeFormat validates and canonicalizes a log format string.
func NormalizeFormat(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "text", "json":
		return strings.ToLower(strings.TrimSpace(s)), nil
	default:
		return "", fmt.Errorf("invalid log format %q (expected text or json)", s)
	}
}

// DefaultDir returns the OS-standard log directory for topsag-cli.
func DefaultDir() string {
	return defaultDirForGOOS(runtime.GOOS, os.Getenv, os.UserHomeDir, os.UserConfigDir)
}

func defaultDirForGOOS(goos string, getenv func(string) string, userHomeDir, userConfigDir func() (string, error)) string {
	switch goos {
	case "darwin":
		home, _ := userHomeDir()
		return filepath.Join(home, "Library", "Logs", "topsag-cli")
	case "windows":
		base := getenv("LOCALAPPDATA")
		if base == "" {
			if cfg, err := userConfigDir(); err == nil && cfg != "" {
				base = cfg
			} else {
				home, _ := userHomeDir()
				base = filepath.Join(home, "AppData", "Local")
			}
		}
		return filepath.Join(base, "topsag-cli", "logs")
	default:
		state := getenv("XDG_STATE_HOME")
		if state == "" {
			home, _ := userHomeDir()
			state = filepath.Join(home, ".local", "state")
		}
		return filepath.Join(state, "topsag-cli")
	}
}

// DailyFileName returns the canonical daily log file name for time t.
func DailyFileName(t time.Time) string {
	return dailyFilePrefix + t.Format(dailyDateLayout) + dailyFileSuffix
}

// DailyFilePath returns the daily log file path inside dir for time t.
func DailyFilePath(dir string, t time.Time) string {
	return filepath.Join(dir, DailyFileName(t))
}

// ParseDailyFileDate parses a canonical topsag-YYYY-MM-DD.log filename.
func ParseDailyFileDate(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, dailyFilePrefix) || !strings.HasSuffix(name, dailyFileSuffix) {
		return time.Time{}, false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(name, dailyFilePrefix), dailyFileSuffix)
	if len(raw) != len(dailyDateLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(dailyDateLayout, raw)
	if err != nil || t.Format(dailyDateLayout) != raw {
		return time.Time{}, false
	}
	return t, true
}

// Setup initializes a structured logger with lazy daily file rotation and optional stderr mirroring.
func Setup(opts Options) (*Handle, error) {
	levelStr := opts.Level
	if strings.TrimSpace(levelStr) == "" {
		levelStr = DefaultLevel
	}
	level, enabled, err := ParseLevel(levelStr)
	if err != nil {
		return nil, err
	}
	formatStr := opts.Format
	if strings.TrimSpace(formatStr) == "" {
		formatStr = DefaultFormat
	}
	format, err := NormalizeFormat(formatStr)
	if err != nil {
		return nil, err
	}
	if opts.MaxDays < 0 || opts.MaxDays > MaxDaysLimit {
		return nil, fmt.Errorf("log_max_days must be between 0 and %d", MaxDaysLimit)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	dir := opts.Dir
	if opts.File == "" && dir == "" {
		dir = DefaultDir()
	}
	if opts.File != "" {
		dir = filepath.Dir(opts.File)
	}

	h := &Handle{
		dir:           dir,
		explicitFile:  opts.File,
		stderrPaused:  &atomic.Bool{},
		stderrEnabled: opts.Stderr && enabled,
		enabled:       enabled,
		now:           nowFn,
		onFileError:   opts.OnFileError,
	}
	if !enabled {
		h.logger = Discard()
		return h, nil
	}

	writer := &dailyFileWriter{
		dir:          dir,
		explicitFile: opts.File,
		maxDays:      opts.MaxDays,
		now:          nowFn,
		onError:      h.reportFileError,
	}
	// Explicit --log-file fails fast so invalid paths are immediately visible to the user.
	if opts.File != "" {
		if f, err := openLogFile(opts.File); err != nil {
			return nil, fmt.Errorf("open log file %q: %w", opts.File, err)
		} else if err := f.Close(); err != nil {
			return nil, err
		}
	}
	h.writer = writer

	handlerOpts := &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactAttr,
	}
	fileHandler := newFormatHandler(format, writer, handlerOpts)

	var stderrHandler slog.Handler
	if opts.Stderr {
		stderrOut := opts.StderrWriter
		if stderrOut == nil {
			stderrOut = os.Stderr
		}
		stderrHandler = newFormatHandler(format, stderrOut, handlerOpts)
	}

	runID := opts.RunID
	if runID == "" {
		runID = newRunID()
	}
	pid := opts.PID
	if pid <= 0 {
		pid = os.Getpid()
	}

	mh := &multiHandler{
		file:         fileHandler,
		stderr:       stderrHandler,
		stderrPaused: h.stderrPaused,
	}
	h.logger = slog.New(mh).With(slog.Int("pid", pid), slog.String("run", runID))
	return h, nil
}

func newFormatHandler(format string, w io.Writer, opts *slog.HandlerOptions) slog.Handler {
	if format == "json" {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

func newRunID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
	}
	return hex.EncodeToString(b[:])
}

// Logger returns the configured slog.Logger, or a no-op logger if Handle is nil or disabled.
func (h *Handle) Logger() *slog.Logger {
	if h == nil || h.logger == nil {
		return Discard()
	}
	return h.logger
}

// Close flushes and closes any open log file.
func (h *Handle) Close() error {
	if h == nil || h.writer == nil {
		return nil
	}
	return h.writer.Close()
}

// PauseStderr pauses or resumes stderr log mirroring (used when entering raw TTY mode).
func (h *Handle) PauseStderr(paused bool) {
	if h == nil || h.stderrPaused == nil {
		return
	}
	h.fileErrorMu.Lock()
	h.stderrPaused.Store(paused)
	var pending error
	if !paused {
		pending, h.pendingFileError = h.pendingFileError, nil
	}
	h.fileErrorMu.Unlock()
	if pending != nil && h.onFileError != nil {
		h.onFileError(pending)
	}
}

func (h *Handle) reportFileError(err error) {
	if h.onFileError == nil {
		return
	}
	h.fileErrorMu.Lock()
	if h.stderrPaused.Load() {
		if h.pendingFileError == nil {
			h.pendingFileError = err
		}
		h.fileErrorMu.Unlock()
		return
	}
	h.fileErrorMu.Unlock()
	h.onFileError(err)
}

// StderrPaused reports whether stderr log mirroring is currently paused.
func (h *Handle) StderrPaused() bool {
	if h == nil || h.stderrPaused == nil {
		return false
	}
	return h.stderrPaused.Load()
}

// StderrEnabled reports whether stderr log mirroring was enabled for this handle.
func (h *Handle) StderrEnabled() bool {
	return h != nil && h.stderrEnabled
}

// Active reports whether logging is enabled (level != off).
func (h *Handle) Active() bool {
	return h != nil && h.enabled
}

// ExplicitFile reports whether a single explicit file path was configured.
func (h *Handle) ExplicitFile() bool {
	return h != nil && h.explicitFile != ""
}

// Dir returns the effective log directory.
func (h *Handle) Dir() string {
	if h == nil {
		return ""
	}
	return h.dir
}

// FilePath returns the active log file path for the current date (or the explicit file path).
func (h *Handle) FilePath() string {
	if h == nil {
		return ""
	}
	if h.explicitFile != "" {
		return h.explicitFile
	}
	if h.dir == "" {
		return ""
	}
	nowFn := h.now
	if nowFn == nil {
		nowFn = time.Now
	}
	return DailyFilePath(h.dir, nowFn())
}

type dailyFileWriter struct {
	mu           sync.Mutex
	dir          string
	explicitFile string
	maxDays      int
	now          func() time.Time
	onError      func(error)

	cleanupDate  string
	cleanupRetry time.Time
	failed       bool
	closed       bool
}

// Recreate the log directory if it was removed while a command was running.
func openLogFile(path string) (*os.File, error) {
	const flags = os.O_CREATE | os.O_APPEND | os.O_WRONLY
	f, err := os.OpenFile(path, flags, 0600)
	if !errors.Is(err, os.ErrNotExist) {
		return f, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, flags, 0600)
}

func (w *dailyFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return len(p), nil
	}

	path := w.explicitFile
	var now time.Time
	if path == "" {
		now = w.now()
		path = DailyFilePath(w.dir, now)
	}
	// Resolve the path on every write so clear and external rotation both
	// redirect the next record written by a running process.
	f, err := openLogFile(path)
	if err != nil {
		w.reportLocked(err)
		return len(p), nil
	}
	if day := now.Format(dailyDateLayout); w.explicitFile == "" && w.maxDays > 0 && w.cleanupDate != day && !now.Before(w.cleanupRetry) {
		if _, err := ClearDailyFiles(w.dir, w.maxDays, now); err != nil {
			w.cleanupRetry = now.Add(time.Minute)
			w.reportLocked(err)
		} else {
			w.cleanupDate = day
		}
	}
	_, writeErr := f.Write(p)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		w.reportLocked(err)
	} else {
		w.failed = false
	}
	return len(p), nil
}

func (w *dailyFileWriter) reportLocked(err error) {
	if !w.failed && w.onError != nil {
		w.onError(err)
	}
	w.failed = true
}

func (w *dailyFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

type multiHandler struct {
	file         slog.Handler
	stderr       slog.Handler
	stderrPaused *atomic.Bool
}

func (m *multiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if m.file != nil && m.file.Enabled(ctx, level) {
		return true
	}
	if m.stderr != nil && !m.stderrPaused.Load() && m.stderr.Enabled(ctx, level) {
		return true
	}
	return false
}

func (m *multiHandler) Handle(ctx context.Context, r slog.Record) error {
	var errs []error
	if m.file != nil && m.file.Enabled(ctx, r.Level) {
		if err := m.file.Handle(ctx, r.Clone()); err != nil {
			errs = append(errs, err)
		}
	}
	if m.stderr != nil && !m.stderrPaused.Load() && m.stderr.Enabled(ctx, r.Level) {
		if err := m.stderr.Handle(ctx, r.Clone()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := &multiHandler{stderrPaused: m.stderrPaused}
	if m.file != nil {
		next.file = m.file.WithAttrs(attrs)
	}
	if m.stderr != nil {
		next.stderr = m.stderr.WithAttrs(attrs)
	}
	return next
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return m
	}
	next := &multiHandler{stderrPaused: m.stderrPaused}
	if m.file != nil {
		next.file = m.file.WithGroup(name)
	}
	if m.stderr != nil {
		next.stderr = m.stderr.WithGroup(name)
	}
	return next
}

// safeMetadataKeys are non-secret diagnostic metadata keys whose names contain
// sensitive words (e.g. token_rotated=true) but never carry secret material.
var safeMetadataKeys = map[string]bool{
	"hastoken":             true,
	"tokenrotated":         true,
	"passwordsource":       true,
	"fallbackpasswordused": true,
	"captcharequired":      true,
	"captchasource":        true,
	"captchaattempt":       true,
	"captchabytes":         true,
	"captchaocrok":         true,
	"commandbytes":         true,
}

var sensitiveKeySubstrings = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"cookie",
	"scode",
	"captcha",
	"conductaudit",
	"temporaryuser",
	"userinfo",
	"rawbody",
	"privatekey",
}

var sensitiveExactKeys = map[string]bool{
	"command":       true,
	"remotecommand": true,
	"shellcommand":  true,
	"cmdtext":       true,
}

func redactAttr(_ []string, a slog.Attr) slog.Attr {
	// Error messages may embed arbitrary transport or server text. Log only a
	// fixed category and leave the original error available to the CLI caller.
	switch a.Key {
	case "err", "error":
		err, _ := a.Value.Any().(error)
		switch {
		case errors.Is(err, context.Canceled):
			return slog.String(a.Key, "canceled")
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
			return slog.String(a.Key, "timeout")
		case errors.Is(err, os.ErrNotExist):
			return slog.String(a.Key, "not_found")
		case errors.Is(err, os.ErrPermission):
			return slog.String(a.Key, "permission_denied")
		default:
			return slog.String(a.Key, "failed")
		}
	}
	if isSensitiveKey(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	return a
}

func isSensitiveKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	norm = strings.ReplaceAll(norm, "_", "")
	norm = strings.ReplaceAll(norm, "-", "")
	if norm == "" || safeMetadataKeys[norm] {
		return false
	}
	if sensitiveExactKeys[norm] {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}
