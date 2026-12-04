package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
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
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0700); err != nil {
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

	if runtime.GOOS != "windows" {
		for _, name := range []string{"project", filepath.Join("project", "sub")} {
			info, err := os.Stat(filepath.Join(remoteRoot, name))
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0700 {
				t.Errorf("uploaded directory %s: mode = %o, want 700", name, got)
			}
		}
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

	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{outDir: 0700, filepath.Join(outDir, "a.txt"): 0600} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s: mode = %o, want %o", name, got, want)
			}
		}
	}

	// Uploads refuse to replace an existing remote file without its ACL.
	if err := os.WriteFile(srcFile, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	options := CopyOptions{
		Direction: CopyUpload, LocalPath: srcFile, RemotePath: "~/blob.bin",
		KnownHosts: knownHosts, Quiet: true, Timeout: 5 * time.Second,
	}
	if _, err := Copy(context.Background(), conn, options); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("replace uploaded file: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(remoteRoot, "blob.bin")); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("existing remote file changed: %v", err)
	}

	// Downloads may replace a local file while preserving its access policy.
	options.Direction, options.LocalPath = CopyDownload, filepath.Join(dlDir, "blob.bin")
	if err := os.WriteFile(options.LocalPath, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(context.Background(), conn, options); err != nil {
		t.Fatalf("replace downloaded file: %v", err)
	}
	if data, err := os.ReadFile(options.LocalPath); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("replacement contents = %d bytes, %v", len(data), err)
	}

	// 5. Verify no credentials leaked into logs.
	logs := logBuf.String()
	for _, secret := range []string{"sftp-user", "sftp-secret-pass"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into sftp logs:\n%s", secret, logs)
		}
	}
}

func TestDownloadEntryName(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "parent/child"} {
		if _, err := downloadEntryName(bad); err == nil {
			t.Fatalf("accepted invalid entry name %q", bad)
		}
	}
	if got, err := downloadEntryName("file.txt"); err != nil || got != "file.txt" {
		t.Fatalf("downloadEntryName = %q, %v", got, err)
	}
}

func TestRecursiveCopyRejectsLocalSymlinks(t *testing.T) {
	remote, local := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(local, "real"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(local, "linked")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Fatal(err)
	}
	conn := newSFTPServer(t, remote)
	options := CopyOptions{
		Direction: CopyUpload, LocalPath: local, RemotePath: "~/upload",
		Recursive: true, KnownHosts: filepath.Join(t.TempDir(), "known_hosts"),
		AcceptNew: true, Quiet: true, Timeout: 5 * time.Second,
	}
	if _, err := Copy(context.Background(), conn, options); err == nil || !strings.Contains(err.Error(), "linked") {
		t.Fatalf("recursive upload symlink error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(remote, "upload")); !os.IsNotExist(err) {
		t.Fatalf("failed transfer left a published directory: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(remote, "download", "linked"), 0700); err != nil {
		t.Fatal(err)
	}
	options.Direction, options.RemotePath = CopyDownload, "~/download"
	explicit := filepath.Join(t.TempDir(), "download")
	if err := os.Rename(local, explicit); err != nil {
		t.Fatal(err)
	}
	options.LocalPath = filepath.Dir(explicit)
	if _, err := Copy(context.Background(), conn, options); err == nil || !strings.Contains(err.Error(), "linked") {
		t.Fatalf("recursive download symlink error = %v", err)
	}
}

func TestUploadRetryKeepsCompletedFilesAndDirectoryModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix directory modes")
	}
	remote, local := t.TempDir(), t.TempDir()
	project := filepath.Join(local, "project")
	sub := filepath.Join(project, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0750); err != nil {
		t.Fatal(err)
	}
	remoteProject := filepath.Join(remote, "project")
	if err := os.Mkdir(remoteProject, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		filepath.Join(project, "a"): "published before failure",
		filepath.Join(sub, "a"):     "published on retry",
	} {
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	locked := filepath.Join(sub, "locked")
	if err := os.Mkdir(locked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "data"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0700) })
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(remoteProject, "sub", "locked"), 0700) })
	link := filepath.Join(sub, "z")
	if err := os.Symlink("a", link); err != nil {
		t.Fatal(err)
	}
	conn := newSFTPServer(t, remote)
	options := CopyOptions{
		Direction: CopyUpload, LocalPath: project, RemotePath: "~/",
		Recursive: true, KnownHosts: filepath.Join(t.TempDir(), "known_hosts"),
		AcceptNew: true, Quiet: true, Timeout: 5 * time.Second,
	}
	if res, err := Copy(context.Background(), conn, options); err == nil || res.Files != 1 {
		t.Fatalf("first attempt: res=%+v err=%v", res, err)
	}
	if data, err := os.ReadFile(filepath.Join(remoteProject, "a")); err != nil || string(data) != "published before failure" {
		t.Fatalf("completed file after failure: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(remoteProject, "sub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed upload published an incomplete subtree: %v", err)
	}
	if leftovers, err := filepath.Glob(filepath.Join(remoteProject, ".topsag-*")); err != nil || len(leftovers) != 0 {
		t.Fatalf("failed upload left staging trees: %v, %v", leftovers, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(project, 0755); err != nil {
		t.Fatal(err)
	}
	options.LocalPath, options.RemotePath = sub, "~/project/"
	if _, err := Copy(context.Background(), conn, options); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(remoteProject, "sub", "a")); err != nil || string(data) != "published on retry" {
		t.Fatalf("completed subtree after retry: %q, %v", data, err)
	}
	for name, want := range map[string]os.FileMode{remoteProject: 0700, filepath.Join(remoteProject, "sub"): 0750} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", name, got, want)
		}
	}
}

func TestDownloadDestinationsUsesLocalFilesystemIdentity(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dir.WriteFile("Example", []byte("preexisting"), 0600); err != nil {
		t.Fatal(err)
	}
	var destinations downloadDestinations
	if err := destinations.check(dir, "Example"); err != nil {
		t.Fatalf("first entry may overwrite a preexisting file: %v", err)
	}
	if err := destinations.record(dir, "Example"); err != nil {
		t.Fatal(err)
	}
	if err := destinations.check(dir, "Example"); err == nil {
		t.Fatal("accepted a duplicate name")
	}
	_, aliasErr := dir.Lstat("example")
	if aliasErr != nil && !errors.Is(aliasErr, os.ErrNotExist) {
		t.Fatal(aliasErr)
	}
	if err := destinations.check(dir, "example"); (err != nil) != (aliasErr == nil) {
		t.Fatalf("case variant: filesystem lookup = %v, check = %v", aliasErr, err)
	}
}

func TestPublishDownloadDirectoryKeepsExistingDirectory(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"staged", "existing"} {
		if err := root.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WriteFile(filepath.Join("staged", "entry"), []byte("contents"), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := root.Stat("existing")
	if err != nil {
		t.Fatal(err)
	}
	if err := publishNewDownload(root, "staged", "existing"); err == nil {
		t.Fatal("publication replaced the existing directory")
	}
	current, err := root.Stat("existing")
	if err != nil || !os.SameFile(original, current) {
		t.Fatalf("existing directory changed: %v", err)
	}
	if err := publishNewDownload(root, "staged", "new"); err != nil {
		t.Fatalf("publish to free directory name: %v", err)
	}
}

func TestPublishNewDownloadKeepsExistingFile(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"staged", "existing"} {
		if err := root.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishNewDownloadFile(root, "staged", "existing"); err == nil {
		t.Fatal("publication replaced the existing file")
	}
	content, err := root.ReadFile("existing")
	if err != nil || string(content) != "existing" {
		t.Fatalf("existing file changed: %q, %v", content, err)
	}
	if err := publishNewDownloadFile(root, "staged", "new"); err != nil {
		t.Fatalf("publish to free filename: %v", err)
	}
}

func TestProgressEscapesControlCharacters(t *testing.T) {
	var out bytes.Buffer
	p := newProgressWriter(&out, "test\nfile\x1b", 1, false)
	p.finish(1)
	if got := out.String(); strings.Count(got, "\n") != 1 || strings.Contains(got, "\x1b") {
		t.Fatalf("progress includes unescaped filename: %q", got)
	}
}

func TestDownloadRollbackRestoresDirectoryAccess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix directory modes")
	}
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	child := filepath.Join("staged", "nested")
	if err := dir.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dir.WriteFile(filepath.Join(child, "file"), []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{child, "staged"} {
		if err := dir.Chmod(name, 0500); err != nil {
			t.Fatal(err)
		}
	}
	if err := discardDownloadTree(dir, "staged"); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Lstat("staged"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging tree remains: %v", err)
	}
}

func TestUploadPublishesPrivateReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix directory modes")
	}
	local, remote := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "entry"), []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	conn := newSFTPServer(t, remote)
	opts := CopyOptions{
		Direction: CopyUpload, LocalPath: local, RemotePath: "~/read-only",
		Recursive: true, KnownHosts: filepath.Join(t.TempDir(), "known_hosts"),
		AcceptNew: true, Quiet: true, Timeout: 5 * time.Second,
	}
	t.Cleanup(func() {
		_ = os.Chmod(local, 0700)
		_ = os.Chmod(filepath.Join(remote, "read-only"), 0700)
	})
	if err := os.Chmod(local, 0555); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(context.Background(), conn, opts); err == nil || !strings.Contains(err.Error(), "cannot safely publish") {
		t.Fatalf("unexpected public read-only directory result: %v", err)
	}
	if _, err := os.Stat(filepath.Join(remote, "read-only")); !os.IsNotExist(err) {
		t.Fatalf("refused transfer published a destination: %v", err)
	}
	if err := os.Chmod(local, 0500); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(context.Background(), conn, opts); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(remote, "read-only"))
	if err != nil || info.Mode().Perm() != 0500 {
		t.Fatalf("private directory permissions = %v, %v", info, err)
	}
}
