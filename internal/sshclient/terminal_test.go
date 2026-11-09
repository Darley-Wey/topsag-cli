//go:build darwin || linux

package sshclient

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func TestInteractiveShellResizeAndTerminalRestore(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	if err = pty.Setsize(slave, &pty.Winsize{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	before, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	started, resized := make(chan struct{}), make(chan struct{})
	s := newServer(t, func(ch ssh.Channel, req *ssh.Request) {
		req.Reply(true, nil)
		switch req.Type {
		case "shell":
			close(started)
			go func() {
				b := make([]byte, 3)
				if _, err := io.ReadFull(ch, b); err != nil {
					return
				}
				ch.Write(b)
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				ch.Close()
			}()
		case "window-change":
			var size struct{ Width, Height, PixelWidth, PixelHeight uint32 }
			ssh.Unmarshal(req.Payload, &size)
			if size.Width == 120 && size.Height == 40 {
				select {
				case <-resized:
				default:
					close(resized)
				}
			}
		}
	}, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		code, err := Run(ctx, s.info, Options{TTY: true, Timeout: time.Second, KnownHosts: filepath.Join(t.TempDir(), "known_hosts"), AcceptNew: true, Stdin: slave, Stdout: &out, Stderr: io.Discard})
		if err == nil && code != 0 {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("shell not started")
	}
	if err = pty.Setsize(slave, &pty.Winsize{Rows: 40, Cols: 120}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-resized:
	case <-ctx.Done():
		t.Fatal("resize not forwarded")
	}
	// A raw terminal passes Ctrl-C as a byte to the remote PTY.
	master.Write([]byte{'a', 3, 'b'})
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("shell did not exit")
	}
	if !bytes.Equal(out.Bytes(), []byte{'a', 3, 'b'}) {
		t.Fatalf("raw input changed: %q", out.Bytes())
	}
	after, _ := term.GetState(int(slave.Fd()))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("terminal mode not restored")
	}
}
