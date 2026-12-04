package sshclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/pkg/sftp"
	"golang.org/x/term"
)

// CopyDirection specifies whether Copy uploads to or downloads from the remote host.
type CopyDirection int

const (
	CopyUpload CopyDirection = iota
	CopyDownload
)

func (d CopyDirection) String() string {
	if d == CopyDownload {
		return "download"
	}
	return "upload"
}

// CopyOptions configures an SFTP-backed SCP file or directory transfer.
type CopyOptions struct {
	Direction        CopyDirection
	LocalPath        string
	RemotePath       string
	Recursive        bool
	Quiet            bool
	Timeout          time.Duration
	KnownHosts       string
	LegacyKnownHosts string
	AcceptNew        bool
	ConfirmHost      func(string) (bool, error)
	Stderr           io.Writer
	Logger           *slog.Logger
}

// CopyResult summarizes a completed transfer.
type CopyResult struct {
	Files int
	Bytes int64
}

// Copy transfers a file or directory using the SSH transport and SFTP subsystem.
func Copy(ctx context.Context, info topsag.Connection, o CopyOptions) (CopyResult, error) {
	parent := ctx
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

	address := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	client, conn, cancelDial, err := dialSSH(ctx, info, dialOptions{
		Timeout:          o.Timeout,
		KnownHosts:       o.KnownHosts,
		LegacyKnownHosts: o.LegacyKnownHosts,
		AcceptNew:        o.AcceptNew,
		ConfirmHost:      o.ConfirmHost,
		Logger:           logger,
	}, "sftp", false)
	if err != nil {
		if parent.Err() != nil {
			return CopyResult{}, parent.Err()
		}
		return CopyResult{}, err
	}
	defer cancelDial()
	defer conn.Close()
	defer client.Close()

	sftpStart := time.Now()
	sc, err := sftp.NewClient(client)
	if err != nil {
		logger.Warn("sftp subsystem init failed", "addr", address, "duration_ms", time.Since(sftpStart).Milliseconds(), "err", err)
		if parent.Err() != nil {
			return CopyResult{}, parent.Err()
		}
		return CopyResult{}, fmt.Errorf("SFTP subsystem: %w", err)
	}
	defer sc.Close()

	// Clear handshake deadline once SFTP is ready so large transfers are not cut short.
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return CopyResult{}, err
	}

	keepCtx, stopKeepAlive := context.WithCancel(ctx)
	defer stopKeepAlive()
	go keepAlive(keepCtx, client, 45*time.Second, logger)

	logger.Info("sftp session started",
		"addr", address,
		"direction", o.Direction.String(),
		"recursive", o.Recursive,
		"init_ms", time.Since(sftpStart).Milliseconds(),
	)

	transferStart := time.Now()
	var res CopyResult
	if o.Direction == CopyUpload {
		res, err = copyUpload(ctx, sc, o, logger)
	} else {
		res, err = copyDownload(ctx, sc, o, logger)
	}
	if err != nil && parent.Err() != nil {
		logger.Info("sftp transfer canceled", "addr", address, "direction", o.Direction.String(), "files", res.Files, "bytes", res.Bytes, "duration_ms", time.Since(transferStart).Milliseconds())
		return res, parent.Err()
	}
	if err != nil {
		logger.Warn("sftp transfer failed", "addr", address, "direction", o.Direction.String(), "files", res.Files, "bytes", res.Bytes, "duration_ms", time.Since(transferStart).Milliseconds(), "err", err)
		return res, err
	}
	logger.Info("sftp transfer completed",
		"addr", address,
		"direction", o.Direction.String(),
		"files", res.Files,
		"bytes", res.Bytes,
		"duration_ms", time.Since(transferStart).Milliseconds(),
	)
	return res, nil
}

func resolveRemotePath(sc *sftp.Client, raw string) (resolved string, expectDir bool, err error) {
	if raw == "" || raw == "." {
		wd, err := sc.Getwd()
		if err != nil {
			return ".", true, nil
		}
		return wd, true, nil
	}
	if raw == "~" || raw == "~/" {
		wd, err := sc.Getwd()
		if err != nil {
			return ".", true, nil
		}
		return wd, true, nil
	}
	expectDir = strings.HasSuffix(raw, "/")
	if strings.HasPrefix(raw, "~/") {
		wd, err := sc.Getwd()
		if err != nil {
			return "", false, fmt.Errorf("resolve remote home directory: %w", err)
		}
		joined := path.Join(wd, strings.TrimPrefix(raw, "~/"))
		return joined, expectDir, nil
	}
	return path.Clean(raw), expectDir, nil
}

func copyUpload(ctx context.Context, sc *sftp.Client, o CopyOptions, logger *slog.Logger) (CopyResult, error) {
	var res CopyResult
	localClean, err := filepath.Abs(o.LocalPath)
	if err != nil {
		return res, err
	}
	info, err := os.Lstat(localClean)
	if err != nil {
		return res, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		info, err = os.Stat(localClean)
		if err != nil {
			return res, err
		}
		if info.IsDir() {
			return res, fmt.Errorf("cannot upload a symbolic link to a directory: %s", localClean)
		}
	}
	remoteResolved, expectDir, err := resolveRemotePath(sc, o.RemotePath)
	if err != nil {
		return res, err
	}

	if info.IsDir() {
		if !o.Recursive {
			return res, fmt.Errorf("%s is a directory; use -r to copy directories", o.LocalPath)
		}
		if !expectDir {
			if remoteInfo, statErr := sc.Stat(remoteResolved); statErr == nil {
				if !remoteInfo.IsDir() {
					return res, fmt.Errorf("remote destination %s is not a directory", o.RemotePath)
				}
				expectDir = true
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return res, statErr
			}
		}
		remoteRoot := remoteResolved
		if expectDir {
			name := filepath.Base(localClean)
			if name == "." || name == ".." || !filepath.IsLocal(name) {
				return res, fmt.Errorf("cannot infer a remote directory name for %s", o.LocalPath)
			}
			remoteRoot = path.Join(remoteResolved, name)
		}

		root, err := os.OpenRoot(localClean)
		if err != nil {
			return res, err
		}
		defer root.Close()
		opened, err := root.Stat(".")
		if err != nil {
			return res, err
		}
		if !os.SameFile(info, opened) {
			return res, fmt.Errorf("upload source changed: %s", localClean)
		}
		if err := sc.MkdirAll(path.Dir(remoteRoot)); err != nil {
			return res, fmt.Errorf("create remote parent directory: %w", err)
		}
		return uploadDirectory(ctx, sc, root, ".", remoteRoot, info, o, logger, false)
	}

	if !info.Mode().IsRegular() {
		return res, fmt.Errorf("unsupported non-regular file %s", o.LocalPath)
	}
	remoteDst := remoteResolved
	if expectDir {
		remoteDst = path.Join(remoteResolved, filepath.Base(localClean))
	} else if remoteInfo, statErr := sc.Stat(remoteResolved); statErr == nil && remoteInfo.IsDir() {
		remoteDst = path.Join(remoteResolved, filepath.Base(localClean))
	}

	n, err := uploadFile(ctx, sc, nil, localClean, remoteDst, info, o, logger)
	if err != nil {
		return res, err
	}
	res.Files = 1
	res.Bytes = n
	return res, nil
}

func uploadDirectory(ctx context.Context, sc *sftp.Client, root *os.Root, localPath, target string, info os.FileInfo, o CopyOptions, logger *slog.Logger, privateParent bool) (res CopyResult, err error) {
	remotePath := target
	mode := info.Mode().Perm()
	published := false
	existing, err := sc.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		staging := path.Join(path.Dir(target), ".topsag-"+rand.Text())
		// Same-parent rename does not need write access on the moved directory.
		// A private ancestor keeps child stages private even after final chmod.
		if !privateParent && mode&0200 == 0 && mode&0077 != 0 {
			return res, fmt.Errorf("cannot safely publish new read-only remote directory %q with group or other access", target)
		}
		if err := createPrivateRemoteDir(sc, staging); err != nil {
			return res, err
		}
		defer func() {
			if cleanupErr := discardRemoteTree(sc, staging); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("clean up remote staging directory %q: %w", staging, cleanupErr))
			}
			if err != nil && !published {
				res = CopyResult{}
			}
		}()
		remotePath = staging
		if !privateParent && mode&0200 != 0 {
			remotePath = path.Join(staging, "tree")
			if err := createPrivateRemoteDir(sc, remotePath); err != nil {
				return res, err
			}
		}
		privateParent = true
	} else if err != nil {
		return res, err
	} else if !existing.IsDir() {
		return res, fmt.Errorf("remote destination %s is not a directory", target)
	}

	entries, err := fs.ReadDir(root.FS(), localPath)
	if err != nil {
		return res, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return res, err
		}
		localEntry := path.Join(localPath, entry.Name())
		remoteEntry := path.Join(remotePath, entry.Name())
		switch {
		case entryInfo.IsDir():
			child, err := uploadDirectory(ctx, sc, root, localEntry, remoteEntry, entryInfo, o, logger, privateParent)
			res.Files += child.Files
			res.Bytes += child.Bytes
			if err != nil {
				return res, err
			}
		case entryInfo.Mode().IsRegular():
			name, err := filepath.Localize(localEntry)
			if err != nil {
				return res, err
			}
			n, err := uploadFile(ctx, sc, root, name, remoteEntry, entryInfo, o, logger)
			if err != nil {
				return res, err
			}
			res.Files++
			res.Bytes += n
		default:
			return res, fmt.Errorf("unsupported recursive upload entry %s: %s", localEntry, entryInfo.Mode().Type())
		}
	}
	if remotePath != target {
		if err := sc.Chmod(remotePath, mode); err != nil {
			return res, fmt.Errorf("set remote directory permissions for %q: %w", target, err)
		}
		if err := sc.Rename(remotePath, target); err != nil {
			return res, fmt.Errorf("could not confirm publication of remote directory %q: %w", target, err)
		}
		published = true
	}
	return res, nil
}

// Secure the empty directory before opening any files inside it.
func createPrivateRemoteDir(sc *sftp.Client, name string) error {
	if err := sc.Mkdir(name); err != nil {
		return fmt.Errorf("create remote staging directory: %w", err)
	}
	if err := sc.Chmod(name, 0700); err != nil {
		_ = sc.RemoveDirectory(name)
		return fmt.Errorf("protect remote staging directory: %w", err)
	}
	return nil
}

// Restore owner access and delete only entries within this staging tree.
func discardRemoteTree(sc *sftp.Client, name string) error {
	info, err := sc.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("remote staging path %q is no longer a directory", name)
	}
	if err := sc.Chmod(name, 0700); err != nil {
		return err
	}
	entries, err := sc.ReadDir(name)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		base := entry.Name()
		if base == "" || base == "." || base == ".." || strings.Contains(base, "/") {
			return fmt.Errorf("invalid remote staging entry %q", base)
		}
		child := path.Join(name, base)
		var err error
		if entry.IsDir() {
			err = discardRemoteTree(sc, child)
		} else {
			err = sc.Remove(child)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	return sc.RemoveDirectory(name)
}

func uploadFile(ctx context.Context, sc *sftp.Client, root *os.Root, localPath, remotePath string, info os.FileInfo, o CopyOptions, logger *slog.Logger) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	open := os.Open
	if root != nil {
		open = root.Open
	}
	src, err := open(localPath)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	opened, err := src.Stat()
	if err != nil {
		return 0, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return 0, fmt.Errorf("upload source changed: %s", localPath)
	}

	if _, err := sc.Lstat(remotePath); err == nil {
		return 0, fmt.Errorf("remote upload destination %q already exists; SFTP cannot preserve its access policy on replacement", remotePath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	stageDir := path.Join(path.Dir(remotePath), ".topsag-"+rand.Text())
	if err := createPrivateRemoteDir(sc, stageDir); err != nil {
		return 0, err
	}
	staged := path.Join(stageDir, "file")
	defer func() {
		_ = sc.Remove(staged)
		_ = sc.RemoveDirectory(stageDir)
	}()
	dst, err := sc.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, fmt.Errorf("create temporary file for %s: %w", remotePath, err)
	}

	prog := newProgressWriter(o.Stderr, filepath.Base(localPath), opened.Size(), o.Quiet)
	defer prog.abort()
	n, copyErr := io.Copy(dst, io.TeeReader(src, prog))
	closeErr := dst.Close()
	if copyErr != nil {
		return n, fmt.Errorf("upload %s: %w", localPath, copyErr)
	}
	if closeErr != nil {
		return n, fmt.Errorf("close temporary file for %s: %w", remotePath, closeErr)
	}
	if err := ctx.Err(); err != nil {
		return n, err
	}
	if err := sc.Chmod(staged, opened.Mode().Perm()); err != nil {
		return n, fmt.Errorf("set remote file permissions for %q: %w", remotePath, err)
	}
	publish := sc.Rename
	if _, supported := sc.HasExtension("hardlink@openssh.com"); supported {
		// Linking an unpublished inode fails atomically if the target exists.
		publish = sc.Link
	}
	if err := publish(staged, remotePath); err != nil {
		return n, fmt.Errorf("could not confirm publication of remote file %q: %w", remotePath, err)
	}
	prog.finish(n)
	logger.Debug("sftp uploaded file", "bytes", n, "duration_ms", time.Since(start).Milliseconds())
	return n, nil
}

func copyDownload(ctx context.Context, sc *sftp.Client, o CopyOptions, logger *slog.Logger) (CopyResult, error) {
	var res CopyResult
	remoteResolved, _, err := resolveRemotePath(sc, o.RemotePath)
	if err != nil {
		return res, err
	}
	remoteInfo, err := sc.Stat(remoteResolved)
	if err != nil {
		return res, fmt.Errorf("stat remote path %s: %w", o.RemotePath, err)
	}

	localPath := filepath.Clean(o.LocalPath)
	localDir := strings.HasSuffix(o.LocalPath, "/") || strings.HasSuffix(o.LocalPath, string(os.PathSeparator)) || o.LocalPath == "." || o.LocalPath == ".."
	if info, err := os.Stat(localPath); err == nil && info.IsDir() {
		localDir = true
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return res, err
	}
	parentPath, localName := filepath.Dir(localPath), filepath.Base(localPath)
	if remoteInfo.IsDir() && !o.Recursive {
		return res, fmt.Errorf("%s is a remote directory; use -r to copy directories", o.RemotePath)
	}
	if localDir {
		parentPath = localPath
		remoteBase := path.Base(remoteResolved)
		if remoteInfo.IsDir() && (remoteBase == "." || remoteBase == "..") {
			absolute, err := sc.RealPath(remoteResolved)
			if err != nil {
				return res, fmt.Errorf("resolve remote download directory %s: %w", o.RemotePath, err)
			}
			if !path.IsAbs(absolute) {
				return res, fmt.Errorf("remote download directory resolved to a relative path: %q", absolute)
			}
			remoteResolved = path.Clean(absolute)
			remoteBase = path.Base(remoteResolved)
		}
		if remoteInfo.IsDir() && remoteBase == "/" {
			remoteBase = "remote"
		}
		localName, err = downloadEntryName(remoteBase)
		if err != nil {
			return res, err
		}
	}

	parent, err := openDownloadParent(parentPath, localDir)
	if err != nil {
		return res, err
	}
	defer parent.Close()
	if remoteInfo.IsDir() {
		err := downloadDirectory(ctx, sc, remoteResolved, parent, localName, remoteInfo, o, logger, &res)
		return res, err
	}
	if !remoteInfo.Mode().IsRegular() {
		return res, fmt.Errorf("unsupported non-regular remote file %s", o.RemotePath)
	}
	n, err := downloadFile(ctx, sc, remoteResolved, parent, localName, remoteInfo, o, logger)
	if err != nil {
		return res, err
	}
	return CopyResult{Files: 1, Bytes: n}, nil
}

func openDownloadParent(dir string, create bool) (*os.Root, error) {
	if !create || dir == "." || dir == ".." || filepath.Dir(dir) == dir {
		return os.OpenRoot(dir)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return nil, err
	}
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return openDownloadDir(parent, filepath.Base(dir))
}

func openDownloadDir(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		err = parent.Mkdir(name, 0700)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("download destination %s is not a directory or is a symbolic link", name)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		dir.Close()
		return nil, fmt.Errorf("could not verify download directory %s", name)
	}
	return dir, nil
}

func downloadDirectory(ctx context.Context, sc *sftp.Client, remotePath string, parent *os.Root, name string, info os.FileInfo, o CopyOptions, logger *slog.Logger, res *CopyResult) (err error) {
	entries, err := sc.ReadDirContext(ctx, remotePath)
	if err != nil {
		return err
	}

	target := name
	counter := res
	_, err = parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		name = ".topsag-" + rand.Text()
		if err := parent.Mkdir(name, 0700); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				if cleanupErr := discardDownloadTree(parent, name); cleanupErr != nil {
					err = errors.Join(err, fmt.Errorf("clean up local staging directory %q: %w", filepath.Join(parent.Name(), name), cleanupErr))
				}
			}
		}()
		counter = &CopyResult{}
	} else if err != nil {
		return err
	}
	dir, err := openDownloadDir(parent, name)
	if err != nil {
		return err
	}
	defer dir.Close()

	var destinations downloadDestinations
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Mode().IsRegular() {
			logger.Debug("sftp skipping non-regular remote entry", "mode", entry.Mode().String())
			continue
		}
		localName, err := downloadEntryName(entry.Name())
		if err != nil {
			return err
		}
		if err := destinations.check(dir, localName); err != nil {
			return err
		}

		remoteEntry := path.Join(remotePath, entry.Name())
		if entry.IsDir() {
			if err := downloadDirectory(ctx, sc, remoteEntry, dir, localName, entry, o, logger, counter); err != nil {
				return err
			}
		} else {
			n, err := downloadFile(ctx, sc, remoteEntry, dir, localName, entry, o, logger)
			if err != nil {
				return err
			}
			counter.Files++
			counter.Bytes += n
		}
		if err := destinations.record(dir, localName); err != nil {
			return err
		}
	}

	if target != name {
		if err := dir.Close(); err != nil {
			return err
		}
		if err := setDownloadDirectoryMode(parent, name, info.Mode().Perm()&0700); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := publishNewDownload(parent, name, target); err != nil {
			return fmt.Errorf("publish download directory %q without replacing an existing destination: %w", target, err)
		}
		res.Files += counter.Files
		res.Bytes += counter.Bytes
	}
	return nil
}

func discardDownloadTree(parent *os.Root, name string) error {
	resetErr := restoreDownloadDirectoryAccess(parent, name)
	removeErr := parent.RemoveAll(name)
	if removeErr == nil {
		return nil
	}
	return errors.Join(resetErr, removeErr)
}

func restoreDownloadDirectoryAccess(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("local staging path %q is no longer a directory", name)
	}
	if err := setDownloadDirectoryMode(parent, name, 0700); err != nil {
		return err
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if entry.IsDir() {
			failures = append(failures, restoreDownloadDirectoryAccess(dir, entry.Name()))
		}
	}
	return errors.Join(failures...)
}

func downloadFile(ctx context.Context, sc *sftp.Client, remotePath string, dir *os.Root, localName string, info os.FileInfo, o CopyOptions, logger *slog.Logger) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	existing, err := dir.Lstat(localName)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if existing != nil && !existing.Mode().IsRegular() {
		return 0, fmt.Errorf("download destination %s is not a regular file", localName)
	}
	staged := ".topsag-" + rand.Text()
	dst, err := openPrivateDownloadFile(dir, staged)
	if err != nil {
		return 0, err
	}
	defer func() {
		if staged != "" {
			_ = dir.Remove(staged)
		}
	}()

	src, err := sc.Open(remotePath)
	if err != nil {
		_ = dst.Close()
		return 0, fmt.Errorf("open remote file %s: %w", remotePath, err)
	}
	prog := newProgressWriter(o.Stderr, path.Base(remotePath), info.Size(), o.Quiet)
	defer prog.abort()
	n, copyErr := io.Copy(dst, io.TeeReader(src, prog))
	srcErr := src.Close()
	var modeErr error
	if copyErr == nil && srcErr == nil && existing != nil {
		current, err := dir.Lstat(localName)
		if err != nil || !os.SameFile(existing, current) {
			modeErr = fmt.Errorf("download destination changed during transfer: %q", localName)
		} else {
			modeErr = preserveDownloadPermissions(dst, dir, localName, current)
		}
	}
	closeErr := dst.Close()
	if err := errors.Join(copyErr, srcErr, modeErr, closeErr); err != nil {
		return n, fmt.Errorf("download %s: %w", remotePath, err)
	}
	if err := ctx.Err(); err != nil {
		return n, err
	}
	publish := dir.Rename
	if existing == nil {
		publish = func(staged, target string) error { return publishNewDownloadFile(dir, staged, target) }
	} else {
		current, err := dir.Lstat(localName)
		if err != nil || !os.SameFile(existing, current) {
			return n, fmt.Errorf("download destination changed before publication: %q", localName)
		}
	}
	if err := publish(staged, localName); err != nil {
		return n, fmt.Errorf("publish downloaded file %q: %w", localName, err)
	}
	staged = ""
	prog.finish(n)
	logger.Debug("sftp downloaded file", "bytes", n, "duration_ms", time.Since(start).Milliseconds())
	return n, nil
}

// Compare filesystem identities rather than guessing how this directory
// handles case, Unicode normalization, or other filename aliases. Only entries
// already published by this transfer participate in the collision check.
type downloadDestinations map[string]os.FileInfo

func (d downloadDestinations) check(dir *os.Root, name string) error {
	if _, exists := d[name]; exists {
		return fmt.Errorf("multiple remote entries target local name %q", name)
	}
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for previous, published := range d {
		if os.SameFile(info, published) {
			return fmt.Errorf("remote entries %q and %q resolve to the same local destination", previous, name)
		}
	}
	return nil
}

func (d *downloadDestinations) record(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if *d == nil {
		*d = make(downloadDestinations)
	}
	(*d)[name] = info
	return nil
}

func publishNewDownloadFile(dir *os.Root, staged, target string) error {
	err := publishNewDownload(dir, staged, target)
	if !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	// Some filesystems reject exclusive rename but still implement
	// an atomic link that refuses to replace an existing file.
	if err := dir.Link(staged, target); err != nil {
		return err
	}
	if err := dir.Remove(staged); err != nil {
		return fmt.Errorf("published download but could not remove staging file: %w", err)
	}
	return nil
}

func downloadEntryName(name string) (string, error) {
	if name == "." || name == ".." || strings.Contains(name, "/") {
		return "", fmt.Errorf("unsafe remote file name %q", name)
	}
	return filepath.Localize(name)
}

type progressWriter struct {
	w      io.Writer
	name   string
	total  int64
	done   int64
	quiet  bool
	isTTY  bool
	lastAt time.Time
	inline bool
}

func newProgressWriter(w io.Writer, name string, total int64, quiet bool) *progressWriter {
	isTTY := false
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		isTTY = true
	}
	quoted := strconv.QuoteToGraphic(name)
	return &progressWriter{w: w, name: quoted[1 : len(quoted)-1], total: total, quiet: quiet, isTTY: isTTY}
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.quiet || p.w == nil || !p.isTTY {
		return len(b), nil
	}
	now := time.Now()
	if now.Sub(p.lastAt) < 200*time.Millisecond {
		return len(b), nil
	}
	p.lastAt = now
	p.inline = true
	if p.total > 0 {
		pct := min(int(p.done*100/p.total), 100)
		fmt.Fprintf(p.w, "\r%s  %3d%%  %s / %s", p.name, pct, formatBytes(p.done), formatBytes(p.total))
	} else {
		fmt.Fprintf(p.w, "\r%s  %s", p.name, formatBytes(p.done))
	}
	return len(b), nil
}

func (p *progressWriter) finish(n int64) {
	if p.quiet || p.w == nil {
		return
	}
	if p.inline {
		fmt.Fprintf(p.w, "\r%s  100%%  %s          \n", p.name, formatBytes(n))
		p.inline = false
	} else {
		fmt.Fprintf(p.w, "%s  100%%  %s\n", p.name, formatBytes(n))
	}
}

func (p *progressWriter) abort() {
	if p.inline && p.w != nil && !p.quiet {
		fmt.Fprintln(p.w)
	}
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
