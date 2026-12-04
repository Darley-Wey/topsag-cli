package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Darley-Wey/topsag-ssh/v2/internal/topsag"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func newSFTPServer(t *testing.T, rootDir string) topsag.Connection {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "sftp-user" && string(pass) == "sftp-secret-pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
						defer ch.Close()
						for req := range reqs {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								req.Reply(true, nil)
								srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(rootDir))
								if err != nil {
									return
								}
								_ = srv.Serve()
								_ = srv.Close()
								return
							}
							req.Reply(false, nil)
						}
					}(ch, requests)
				}
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return topsag.Connection{
		Host:     "127.0.0.1",
		Port:     addr.Port,
		User:     "sftp-user",
		Password: "sftp-secret-pass",
	}
}

func TestCopySingleFileLargeBinaryAndDirectoryRoundTrip(t *testing.T) {
	remoteRoot := t.TempDir()
	localRoot := t.TempDir()
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	conn := newSFTPServer(t, remoteRoot)

	// 1. Upload a 256 KiB binary file into remote directory via trailing slash & ~.
	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(localRoot, "blob.bin")
	if err := os.WriteFile(srcFile, payload, 0644); err != nil {
		t.Fatal(err)
	}
	var stderr, logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	res, err := Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyUpload,
		LocalPath:  srcFile,
		RemotePath: "~/",
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		AcceptNew:  true,
		Stderr:     &stderr,
		Logger:     logger,
	})
	if err != nil || res.Files != 1 || res.Bytes != int64(len(payload)) {
		t.Fatalf("upload failed: res=%+v err=%v", res, err)
	}
	gotUploaded, err := os.ReadFile(filepath.Join(remoteRoot, "blob.bin"))
	if err != nil || !bytes.Equal(gotUploaded, payload) {
		t.Fatalf("uploaded payload mismatch: err=%v len=%d", err, len(gotUploaded))
	}
	if !strings.Contains(stderr.String(), "blob.bin") || !strings.Contains(stderr.String(), "100%") {
		t.Fatalf("missing progress output: %q", stderr.String())
	}

	// 2. Download the file back into a local directory with -q (quiet).
	stderr.Reset()
	dlDir := filepath.Join(localRoot, "downloaded")
	if err := os.MkdirAll(dlDir, 0755); err != nil {
		t.Fatal(err)
	}
	res, err = Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyDownload,
		LocalPath:  dlDir,
		RemotePath: "~/blob.bin",
		Quiet:      true,
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		Stderr:     &stderr,
		Logger:     logger,
	})
	if err != nil || res.Files != 1 || res.Bytes != int64(len(payload)) {
		t.Fatalf("download failed: res=%+v err=%v", res, err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("quiet mode wrote to stderr: %q", stderr.String())
	}
	gotDownloaded, err := os.ReadFile(filepath.Join(dlDir, "blob.bin"))
	if err != nil || !bytes.Equal(gotDownloaded, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v", err)
	}

	// 3. Directory upload without -r must fail; with -r succeeds recursively.
	srcDir := filepath.Join(localRoot, "project")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("hello"), 0644)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "b.txt"), []byte("world"), 0644)

	if _, err := Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyUpload,
		LocalPath:  srcDir,
		RemotePath: "~/",
		Recursive:  false,
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		Stderr:     io.Discard,
	}); err == nil || !strings.Contains(err.Error(), "-r") {
		t.Fatalf("expected non-recursive dir error, got %v", err)
	}

	res, err = Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyUpload,
		LocalPath:  srcDir,
		RemotePath: "~/",
		Recursive:  true,
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		Stderr:     io.Discard,
		Logger:     logger,
	})
	if err != nil || res.Files != 2 || res.Bytes != 10 {
		t.Fatalf("recursive upload failed: res=%+v err=%v", res, err)
	}

	// 4. Directory download without -r must fail; with -r succeeds recursively.
	if _, err := Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyDownload,
		LocalPath:  filepath.Join(localRoot, "out-dir"),
		RemotePath: "~/project",
		Recursive:  false,
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		Stderr:     io.Discard,
	}); err == nil || !strings.Contains(err.Error(), "-r") {
		t.Fatalf("expected non-recursive remote dir error, got %v", err)
	}

	outDir := filepath.Join(localRoot, "out-project")
	res, err = Copy(context.Background(), conn, CopyOptions{
		Direction:  CopyDownload,
		LocalPath:  outDir,
		RemotePath: "~/project",
		Recursive:  true,
		Timeout:    5 * time.Second,
		KnownHosts: knownHosts,
		Stderr:     io.Discard,
		Logger:     logger,
	})
	if err != nil || res.Files != 2 || res.Bytes != 10 {
		t.Fatalf("recursive download failed: res=%+v err=%v", res, err)
	}
	b1, err := os.ReadFile(filepath.Join(outDir, "a.txt"))
	b2, err2 := os.ReadFile(filepath.Join(outDir, "sub", "b.txt"))
	if err != nil || err2 != nil || string(b1) != "hello" || string(b2) != "world" {
		t.Fatalf("recursive download mismatch: %q %q (%v %v)", b1, b2, err, err2)
	}

	// 5. Verify no credentials leaked into logs.
	logs := logBuf.String()
	for _, secret := range []string{"sftp-user", "sftp-secret-pass"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into sftp logs:\n%s", secret, logs)
		}
	}
}

func TestSafeJoinLocalBlocksPathTraversal(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../escape", "a/../../escape", "/etc/passwd"} {
		if _, err := safeJoinLocal(root, bad); err == nil {
			t.Fatalf("accepted unsafe relative path %q", bad)
		}
	}
	good, err := safeJoinLocal(root, "sub/file.txt")
	if err != nil || good != filepath.Join(root, "sub", "file.txt") {
		t.Fatalf("rejected safe path: %q %v", good, err)
	}
}
