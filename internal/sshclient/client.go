package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"
)

type Options struct {
	Command          string
	TTY              bool
	Timeout          time.Duration
	KnownHosts       string
	LegacyKnownHosts string
	AcceptNew        bool
	ConfirmHost      func(string) (bool, error)
	Stdin            io.Reader
	Stdout, Stderr   io.Writer
	Logger           *slog.Logger
	OnRawTTY         func(entering bool)
}

func HostKeyCallback(path string, acceptNew bool, confirm func(string) (bool, error)) (ssh.HostKeyCallback, error) {
	return hostKeyCallbackWithLogger(path, "", acceptNew, confirm, logging.Discard())
}

func hostKeyCallbackWithLogger(path, legacyPath string, acceptNew bool, confirm func(string) (bool, error), logger *slog.Logger) (ssh.HostKeyCallback, error) {
	if logger == nil {
		logger = logging.Discard()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		check, err := knownhosts.New(path)
		if err != nil {
			logger.Warn("ssh known_hosts read failed", "host", host, "err", err)
			return err
		}
		err = check(host, remote, key)
		if err == nil {
			logger.Debug("ssh host key verified", "host", host, "key_type", key.Type(), "fingerprint", fp)
			return nil
		}
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) || len(mismatch.Want) > 0 {
			logger.Warn("ssh host key mismatch", "host", host, "key_type", key.Type(), "fingerprint", fp)
			return fmt.Errorf("SSH host key rejected for %s; verify the server and %s: %w", host, path, err)
		}
		if legacyPath != "" {
			legacyCheck, readErr := knownhosts.New(legacyPath)
			switch {
			case errors.Is(readErr, os.ErrNotExist):
			case readErr != nil:
				return fmt.Errorf("read previous SSH host keys: %w", readErr)
			default:
				legacyErr := legacyCheck(host, remote, key)
				if legacyErr == nil {
					logger.Debug("ssh host key verified", "host", host, "key_type", key.Type(), "fingerprint", fp)
					return nil
				}
				var unknown *knownhosts.KeyError
				if !errors.As(legacyErr, &unknown) || len(unknown.Want) > 0 {
					return fmt.Errorf("SSH host key rejected for %s; verify the server and %s: %w", host, legacyPath, legacyErr)
				}
			}
		}
		accept := acceptNew
		decision := "accepted_new"
		if !accept && confirm != nil {
			accept, err = confirm(fmt.Sprintf("Trust SSH host %s (%s %s)?", host, key.Type(), fp))
			if err != nil {
				return err
			}
			decision = "confirmed_interactive"
		}
		if !accept {
			logger.Warn("ssh host key unknown and rejected", "host", host, "key_type", key.Type(), "fingerprint", fp)
			return fmt.Errorf("unknown SSH host key for %s (%s); verify the fingerprint and use --accept-new or connect interactively", host, fp)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(host)}, key))
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr == nil {
			logger.Info("ssh host key saved", "host", host, "key_type", key.Type(), "fingerprint", fp, "decision", decision)
		}
		return closeErr
	}, nil
}

type dialOptions struct {
	Timeout          time.Duration
	KnownHosts       string
	LegacyKnownHosts string
	AcceptNew        bool
	ConfirmHost      func(string) (bool, error)
	Logger           *slog.Logger
}

func dialSSH(ctx context.Context, info topsag.Connection, o dialOptions, mode string, tty bool) (*ssh.Client, net.Conn, context.CancelFunc, error) {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	logger := o.Logger
	if logger == nil {
		logger = logging.Discard()
	}
	check, err := hostKeyCallbackWithLogger(o.KnownHosts, o.LegacyKnownHosts, o.AcceptNew, o.ConfirmHost, logger)
	if err != nil {
		return nil, nil, nil, err
	}
	address := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	dialStart := time.Now()
	logger.Debug("ssh dial start", "addr", address, "mode", mode, "tty", tty, "timeout_ms", timeout.Milliseconds())
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		logger.Warn("ssh dial failed", "addr", address, "duration_ms", time.Since(dialStart).Milliseconds(), "err", err)
		return nil, nil, nil, fmt.Errorf("SSH dial: %w", err)
	}
	logger.Debug("ssh tcp connected", "addr", address, "duration_ms", time.Since(dialStart).Milliseconds())
	dialCtx, cancel := context.WithCancel(ctx)
	go func() { <-dialCtx.Done(); conn.Close() }()
	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		cancel()
		conn.Close()
		return nil, nil, nil, err
	}
	handshakeStart := time.Now()
	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: info.User, HostKeyCallback: check, Timeout: timeout,
		Auth: []ssh.AuthMethod{ssh.Password(info.Password), ssh.KeyboardInteractive(func(_ string, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = info.Password
			}
			return answers, nil
		})},
	})
	if err != nil {
		logger.Warn("ssh handshake failed", "addr", address, "duration_ms", time.Since(handshakeStart).Milliseconds(), "err", err)
		cancel()
		conn.Close()
		return nil, nil, nil, fmt.Errorf("SSH handshake: %w", err)
	}
	logger.Debug("ssh handshake completed", "addr", address, "duration_ms", time.Since(handshakeStart).Milliseconds())
	client := ssh.NewClient(clientConn, channels, requests)
	return client, conn, cancel, nil
}

// Run opens an SSH transport directly; no ssh executable, shell wrapper, or askpass helper is used.
// Once an exec request has been sent it is never retried, even if the transport fails.
func Run(ctx context.Context, info topsag.Connection, o Options) (code int, runErr error) {
	parent := ctx
	defer func() {
		if parent.Err() != nil {
			code, runErr = 130, parent.Err()
		}
	}()
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	logger := o.Logger
	if logger == nil {
		logger = logging.Discard()
	}
	mode := "shell"
	if o.Command != "" {
		mode = "exec"
	}
	address := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	client, conn, cancel, err := dialSSH(ctx, info, dialOptions{
		Timeout:          o.Timeout,
		KnownHosts:       o.KnownHosts,
		LegacyKnownHosts: o.LegacyKnownHosts,
		AcceptNew:        o.AcceptNew,
		ConfirmHost:      o.ConfirmHost,
		Logger:           logger,
	}, mode, o.TTY)
	if err != nil {
		return 255, err
	}
	defer cancel()
	defer conn.Close()
	defer client.Close()
	ctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	session, err := client.NewSession()
	if err != nil {
		logger.Warn("ssh session open failed", "addr", address, "err", err)
		return 255, fmt.Errorf("SSH session: %w", err)
	}
	defer session.Close()
	session.Stdout, session.Stderr = o.Stdout, o.Stderr
	input, err := session.StdinPipe()
	if err != nil {
		return 255, err
	}
	fd := -1
	if f, ok := o.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd = int(f.Fd())
	}
	if o.Command == "" && o.TTY && fd < 0 {
		return 255, errors.New("interactive SSH requires a terminal; pass a remote command or disable PTY")
	}
	width, height := 80, 24
	if o.TTY {
		if fd >= 0 {
			if w, h, e := term.GetSize(fd); e == nil && w > 0 && h > 0 {
				width, height = w, h
			}
			if o.OnRawTTY != nil {
				o.OnRawTTY(true)
			}
			state, err := term.MakeRaw(fd)
			if err != nil {
				if o.OnRawTTY != nil {
					o.OnRawTTY(false)
				}
				return 255, err
			}
			if o.OnRawTTY != nil {
				defer o.OnRawTTY(false)
			}
			defer term.Restore(fd, state)
		}
		terminal := os.Getenv("TERM")
		if terminal == "" {
			terminal = "xterm-256color"
		}
		modes := ssh.TerminalModes{ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
		if o.Command != "" {
			modes[ssh.ECHO] = 0
		}
		if err = session.RequestPty(terminal, height, width, modes); err != nil {
			logger.Warn("ssh pty request failed", "addr", address, "term", terminal, "width", width, "height", height, "err", err)
			return 255, fmt.Errorf("SSH PTY: %w", err)
		}
		logger.Debug("ssh pty allocated", "term", terminal, "width", width, "height", height, "echo_off", o.Command != "")
	}
	sessionStart := time.Now()
	if o.Command == "" {
		err = session.Shell()
	} else {
		err = session.Start(o.Command)
	}
	if err != nil {
		logger.Warn("ssh start failed", "addr", address, "mode", mode, "err", err)
		return 255, fmt.Errorf("SSH start: %w", err)
	}
	logger.Info("ssh session started", "addr", address, "mode", mode, "tty", o.TTY, "command_bytes", len(o.Command))
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return 255, err
	}
	go keepAlive(ctx, client, 45*time.Second, logger)
	if o.TTY && fd >= 0 {
		go resize(ctx, session, fd, width, height, logger)
	}
	// The caller owns stdin. Do not wait on a blocked terminal read when the remote exits.
	go func() { _, _ = io.Copy(input, o.Stdin); _ = input.Close() }()
	err = session.Wait()
	sessionDurMs := time.Since(sessionStart).Milliseconds()
	if ctx.Err() != nil {
		logger.Info("ssh session canceled", "addr", address, "mode", mode, "duration_ms", sessionDurMs)
		return 130, ctx.Err()
	}
	if err == nil {
		logger.Info("ssh session ended", "addr", address, "mode", mode, "exit_code", 0, "duration_ms", sessionDurMs)
		return 0, nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitStatus(); code >= 0 {
			logger.Info("ssh session ended", "addr", address, "mode", mode, "exit_code", code, "duration_ms", sessionDurMs)
			return code, nil
		}
		logger.Warn("ssh session terminated by signal", "addr", address, "mode", mode, "signal", exit.Signal(), "duration_ms", sessionDurMs)
		return 255, fmt.Errorf("remote process terminated by signal %s", exit.Signal())
	}
	logger.Warn("ssh session ended without exit status", "addr", address, "mode", mode, "duration_ms", sessionDurMs, "err", err)
	return 255, fmt.Errorf("SSH connection ended without an exit status; command outcome may be unknown: %w", err)
}

func keepAlive(ctx context.Context, client *ssh.Client, timeout time.Duration, logger *slog.Logger) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		start := time.Now()
		done := make(chan error, 1)
		go func() { _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); done <- err }()
		timer := time.NewTimer(timeout)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case err := <-done:
			timer.Stop()
			if err != nil {
				logger.Warn("ssh keepalive failed", "duration_ms", time.Since(start).Milliseconds(), "err", err)
				client.Close()
				return
			}
			logger.Debug("ssh keepalive ok", "duration_ms", time.Since(start).Milliseconds())
		case <-timer.C:
			logger.Warn("ssh keepalive timed out", "timeout_ms", timeout.Milliseconds())
			client.Close()
			return
		}
	}
}

// Polling also works on Windows consoles, where SIGWINCH is unavailable.
func resize(ctx context.Context, s *ssh.Session, fd, width, height int, logger *slog.Logger) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w, h, err := term.GetSize(fd)
			if err == nil && w > 0 && h > 0 && (w != width || h != height) {
				if s.WindowChange(h, w) != nil {
					return
				}
				width, height = w, h
				logger.Debug("ssh window resized", "width", w, "height", h)
			}
		}
	}
}

func IsYes(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "yes") || strings.EqualFold(strings.TrimSpace(s), "y")
}
