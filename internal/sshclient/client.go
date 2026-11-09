package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Darley-Wey/topsag-ssh/v2/internal/topsag"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"
)

type Options struct {
	Command        string
	TTY            bool
	Timeout        time.Duration
	KnownHosts     string
	AcceptNew      bool
	ConfirmHost    func(string) (bool, error)
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

func HostKeyCallback(path string, acceptNew bool, confirm func(string) (bool, error)) (ssh.HostKeyCallback, error) {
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
		check, err := knownhosts.New(path)
		if err != nil {
			return err
		}
		err = check(host, remote, key)
		if err == nil {
			return nil
		}
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) || len(mismatch.Want) > 0 {
			return fmt.Errorf("SSH host key rejected for %s; verify the server and %s: %w", host, path, err)
		}
		accept := acceptNew
		if !accept && confirm != nil {
			accept, err = confirm(fmt.Sprintf("Trust SSH host %s (%s %s)?", host, key.Type(), ssh.FingerprintSHA256(key)))
			if err != nil {
				return err
			}
		}
		if !accept {
			return fmt.Errorf("unknown SSH host key for %s (%s); verify the fingerprint and use --accept-new or connect interactively", host, ssh.FingerprintSHA256(key))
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
		return closeErr
	}, nil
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
	check, err := HostKeyCallback(o.KnownHosts, o.AcceptNew, o.ConfirmHost)
	if err != nil {
		return 255, err
	}
	address := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	conn, err := (&net.Dialer{Timeout: o.Timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return 255, fmt.Errorf("SSH dial: %w", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); conn.Close() }()
	if err = conn.SetDeadline(time.Now().Add(o.Timeout)); err != nil {
		return 255, err
	}
	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: info.User, HostKeyCallback: check, Timeout: o.Timeout,
		Auth: []ssh.AuthMethod{ssh.Password(info.Password), ssh.KeyboardInteractive(func(_ string, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = info.Password
			}
			return answers, nil
		})},
	})
	if err != nil {
		return 255, fmt.Errorf("SSH handshake: %w", err)
	}
	client := ssh.NewClient(clientConn, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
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
	if o.Command == "" && fd < 0 {
		return 255, errors.New("interactive SSH requires a terminal; use topsag exec for commands")
	}
	width, height := 80, 24
	if o.TTY {
		if fd >= 0 {
			if w, h, e := term.GetSize(fd); e == nil && w > 0 && h > 0 {
				width, height = w, h
			}
			state, err := term.MakeRaw(fd)
			if err != nil {
				return 255, err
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
			return 255, fmt.Errorf("SSH PTY: %w", err)
		}
	}
	if o.Command == "" {
		err = session.Shell()
	} else {
		err = session.Start(o.Command)
	}
	if err != nil {
		return 255, fmt.Errorf("SSH start: %w", err)
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return 255, err
	}
	go keepAlive(ctx, client, 45*time.Second)
	if o.TTY && fd >= 0 {
		go resize(ctx, session, fd, width, height)
	}
	// The caller owns stdin. Do not wait on a blocked terminal read when the remote exits.
	go func() { _, _ = io.Copy(input, o.Stdin); _ = input.Close() }()
	err = session.Wait()
	if ctx.Err() != nil {
		return 130, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitStatus(); code >= 0 {
			return code, nil
		}
		return 255, fmt.Errorf("remote process terminated by signal %s", exit.Signal())
	}
	return 255, fmt.Errorf("SSH connection ended without an exit status; command outcome may be unknown: %w", err)
}

func keepAlive(ctx context.Context, client *ssh.Client, timeout time.Duration) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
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
				client.Close()
				return
			}
		case <-timer.C:
			client.Close()
			return
		}
	}
}

// Polling also works on Windows consoles, where SIGWINCH is unavailable.
func resize(ctx context.Context, s *ssh.Session, fd, width, height int) {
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
			}
		}
	}
}

func IsYes(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "yes") || strings.EqualFold(strings.TrimSpace(s), "y")
}
