package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"golang.org/x/crypto/ssh"
)

type server struct {
	info        topsag.Connection
	key         ssh.Signer
	requests    chan string
	commands    chan string
	connections atomic.Int32
	listener    net.Listener
	done        chan struct{}
}

func newServer(t *testing.T, handler func(ssh.Channel, *ssh.Request), keyboard bool) *server {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	s := &server{info: topsag.Connection{Host: host, Port: port, User: "dynamic-user", Password: "dynamic-password"}, key: key, requests: make(chan string, 20), commands: make(chan string, 2), listener: ln, done: make(chan struct{})}
	conf := &ssh.ServerConfig{}
	if keyboard {
		conf.KeyboardInteractiveCallback = func(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge(meta.User(), "", []string{"Password:"}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) != 1 || answers[0] != s.info.Password {
				return nil, errors.New("bad password")
			}
			return nil, nil
		}
	} else {
		conf.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if meta.User() != s.info.User || string(password) != s.info.Password {
				return nil, errors.New("bad credentials")
			}
			return nil, nil
		}
	}
	conf.AddHostKey(key)
	go func() {
		defer close(s.done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.connections.Add(1)
			go func() {
				defer conn.Close()
				sc, channels, requests, err := ssh.NewServerConn(conn, conf)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					ch, reqs, err := channel.Accept()
					if err != nil {
						return
					}
					go func() {
						defer ch.Close()
						for req := range reqs {
							select {
							case s.requests <- req.Type:
							default:
							}
							if req.Type == "exec" {
								var cmd struct{ Command string }
								ssh.Unmarshal(req.Payload, &cmd)
								s.commands <- cmd.Command
							}
							handler(ch, req)
						}
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-s.done })
	return s
}

func TestExecOutputExitAndPTY(t *testing.T) {
	for _, pty := range []bool{false, true} {
		t.Run(fmt.Sprint(pty), func(t *testing.T) {
			large := strings.Repeat("data\n", 20000)
			s := newServer(t, func(ch ssh.Channel, req *ssh.Request) {
				req.Reply(true, nil)
				if req.Type == "exec" {
					io.WriteString(ch, large)
					io.WriteString(ch.Stderr(), "remote error\n")
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{23}))
					ch.Close()
				}
			}, pty)
			var out, stderr bytes.Buffer
			code, err := Run(context.Background(), s.info, Options{Command: "printf '%s' 'a b'; exit 23", TTY: pty, Timeout: time.Second, KnownHosts: filepath.Join(t.TempDir(), "known_hosts"), AcceptNew: true, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &stderr})
			if err != nil || code != 23 {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if out.String() != large || stderr.String() != "remote error\n" {
				t.Fatalf("output lost: stdout=%d stderr=%q", out.Len(), stderr.String())
			}
			if got := <-s.commands; got != "printf '%s' 'a b'; exit 23" {
				t.Fatalf("command changed: %q", got)
			}
			first := <-s.requests
			if (first == "pty-req") != pty {
				t.Fatalf("PTY request=%s wanted=%v", first, pty)
			}
			if s.connections.Load() != 1 {
				t.Fatal("exec was retried")
			}
		})
	}
}

func TestHostKeyTrustAndMismatch(t *testing.T) {
	s := newServer(t, func(ch ssh.Channel, req *ssh.Request) {}, false)
	path := filepath.Join(t.TempDir(), "known_hosts")
	remote := s.listener.Addr()
	host := remote.String()
	check, err := HostKeyCallback(path, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = check(host, remote, s.key.PublicKey()); err == nil {
		t.Fatal("unknown key accepted")
	}
	check, _ = HostKeyCallback(path, true, nil)
	if err = check(host, remote, s.key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	check, _ = HostKeyCallback(path, false, nil)
	if err = check(host, remote, s.key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	check, _ = HostKeyCallback(path, true, nil)
	if err = check(host, remote, other.PublicKey()); err == nil {
		t.Fatal("changed key accepted with accept-new")
	}
	check, err = hostKeyCallbackWithLogger(filepath.Join(t.TempDir(), "known_hosts"), path, true, nil, logging.Discard())
	if err != nil {
		t.Fatal(err)
	}
	if err := check(host, remote, s.key.PublicKey()); err != nil {
		t.Fatalf("legacy host key should be trusted: %v", err)
	}
	if err := check(host, remote, other.PublicKey()); err == nil {
		t.Fatal("changed legacy host key accepted with accept-new")
	}
}

func TestCancellationAndLostExitStatus(t *testing.T) {
	for _, cancelRun := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelRun), func(t *testing.T) {
			started := make(chan struct{})
			s := newServer(t, func(ch ssh.Channel, req *ssh.Request) {
				req.Reply(true, nil)
				if req.Type == "exec" {
					close(started)
					if !cancelRun {
						ch.Close()
					}
				}
			}, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if cancelRun {
				go func() { <-started; cancel() }()
			}
			code, err := Run(ctx, s.info, Options{Command: "mutating-command", KnownHosts: filepath.Join(t.TempDir(), "known_hosts"), AcceptNew: true, Timeout: time.Second, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
			if err == nil {
				t.Fatal("missing failure")
			}
			if cancelRun && code != 130 {
				t.Fatalf("cancel code %d: %v", code, err)
			}
			if !cancelRun && code != 255 {
				t.Fatalf("lost exit code %d: %v", code, err)
			}
			if s.connections.Load() != 1 {
				t.Fatal("command was retried")
			}
		})
	}
}

func TestRunLoggingRedactsCommandAndCredentials(t *testing.T) {
	s := newServer(t, func(ch ssh.Channel, req *ssh.Request) {
		req.Reply(true, nil)
		if req.Type == "exec" {
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			ch.Close()
		}
	}, false)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	secretCmd := "mysql -uops -pTopSecretPass123 -e 'SELECT 1'"
	code, err := Run(context.Background(), s.info, Options{
		Command:    secretCmd,
		KnownHosts: filepath.Join(t.TempDir(), "known_hosts"),
		AcceptNew:  true,
		Timeout:    time.Second,
		Stdin:      strings.NewReader(""),
		Stdout:     io.Discard,
		Stderr:     io.Discard,
		Logger:     logger,
	})
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	logs := logBuf.String()
	for _, want := range []string{"ssh handshake completed", "ssh session started", "ssh session ended", fmt.Sprintf("command_bytes=%d", len(secretCmd))} {
		if !strings.Contains(logs, want) {
			t.Errorf("missing expected log %q in:\n%s", want, logs)
		}
	}
	for _, secret := range []string{secretCmd, "TopSecretPass123", s.info.User, s.info.Password} {
		if strings.Contains(logs, secret) {
			t.Errorf("secret %q leaked into sshclient logs:\n%s", secret, logs)
		}
	}
}
