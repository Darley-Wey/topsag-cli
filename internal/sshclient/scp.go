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
	if parent.Err() != nil {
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
		type directoryMode struct {
			path string
			mode os.FileMode
		}
		var createdDirs []directoryMode
		err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			remoteDst := path.Join(remoteRoot, rel)
			if d.IsDir() {
				info, err := d.Info()
				if err != nil {
					return err
				}
				created, err := createRemoteUploadDir(sc, remoteDst)
				if err != nil {
					return err
				}
				if created {
					createdDirs = append(createdDirs, directoryMode{path: remoteDst, mode: info.Mode().Perm()})
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("unsupported recursive upload entry %s: %s", rel, d.Type())
			}
			entryInfo, err := d.Info()
			if err != nil {
				return err
			}
			localEntry, err := filepath.Localize(rel)
			if err != nil {
				return err
			}
			n, err := uploadFile(ctx, sc, root, localEntry, remoteDst, entryInfo, o, logger)
			if err != nil {
				return err
			}
			res.Files++
			res.Bytes += n
			return nil
		})
		if err != nil {
			return res, err
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			dir := createdDirs[i]
			if err := sc.Chmod(dir.path, dir.mode); err != nil {
				return res, fmt.Errorf("set remote directory permissions for %s: %w", dir.path, err)
			}
		}
		return res, nil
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

// A new directory must be private before any files are written into it.
func createRemoteUploadDir(sc *sftp.Client, name string) (bool, error) {
	info, err := sc.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		if mkdirErr := sc.Mkdir(name); mkdirErr == nil {
			if err := sc.Chmod(name, 0700); err != nil {
				_ = sc.RemoveDirectory(name)
				return false, fmt.Errorf("protect new remote directory %s: %w", name, err)
			}
			return true, nil
		} else {
			info, err = sc.Lstat(name)
			if err != nil {
				return false, fmt.Errorf("create remote directory %s: %w", name, mkdirErr)
			}
		}
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("remote destination %s is not a directory", name)
	}
	return false, nil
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

	staged := path.Join(path.Dir(remotePath), ".topsag-"+rand.Text())
	dst, err := sc.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, fmt.Errorf("create temporary file for %s: %w", remotePath, err)
	}
	defer func() {
		if staged != "" {
			_ = sc.Remove(staged)
		}
	}()
	if err := dst.Chmod(0600); err != nil {
		_ = dst.Close()
		return 0, fmt.Errorf("protect temporary file for %s: %w", remotePath, err)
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
	if perm := opened.Mode().Perm(); perm != 0 {
		if err := sc.Chmod(staged, perm); err != nil {
			logger.Debug("sftp chmod skipped", "err", err)
		}
	}
	rename := sc.Rename
	if _, supported := sc.HasExtension("posix-rename@openssh.com"); supported {
		rename = sc.PosixRename
	}
	if err := rename(staged, remotePath); err != nil {
		return n, fmt.Errorf("publish remote file %s: %w", remotePath, err)
	}
	staged = ""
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
	root, _, err := openDownloadDir(parent, filepath.Base(dir))
	return root, err
}

func openDownloadDir(parent *os.Root, name string) (*os.Root, bool, error) {
	created := false
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		err = parent.Mkdir(name, 0700)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
		created = err == nil
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("download destination %s is not a directory or is a symbolic link", name)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, false, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		dir.Close()
		return nil, false, fmt.Errorf("could not verify download directory %s", name)
	}
	return dir, created, nil
}

func downloadDirectory(ctx context.Context, sc *sftp.Client, remotePath string, parent *os.Root, name string, info os.FileInfo, o CopyOptions, logger *slog.Logger, res *CopyResult) error {
	entries, err := sc.ReadDirContext(ctx, remotePath)
	if err != nil {
		return err
	}
	dir, created, err := openDownloadDir(parent, name)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		localName, err := downloadEntryName(entry.Name())
		if err != nil {
			return err
		}
		remoteEntry := path.Join(remotePath, entry.Name())
		switch {
		case entry.IsDir():
			if err := downloadDirectory(ctx, sc, remoteEntry, dir, localName, entry, o, logger, res); err != nil {
				return err
			}
		case entry.Mode().IsRegular():
			n, err := downloadFile(ctx, sc, remoteEntry, dir, localName, entry, o, logger)
			if err != nil {
				return err
			}
			res.Files++
			res.Bytes += n
		default:
			logger.Debug("sftp skipping non-regular remote entry", "mode", entry.Mode().String())
		}
	}
	if created {
		// Apply restrictive source modes after children have been copied.
		f, err := dir.Open(".")
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Chmod(info.Mode().Perm() & 0700)
	}
	return nil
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
	dst, err := dir.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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
		modeErr = dst.Chmod(existing.Mode().Perm())
	}
	closeErr := dst.Close()
	if err := errors.Join(copyErr, srcErr, modeErr, closeErr); err != nil {
		return n, fmt.Errorf("download %s: %w", remotePath, err)
	}
	if err := ctx.Err(); err != nil {
		return n, err
	}
	if err := dir.Rename(staged, localName); err != nil {
		return n, fmt.Errorf("publish downloaded file %s: %w", localName, err)
	}
	staged = ""
	prog.finish(n)
	logger.Debug("sftp downloaded file", "bytes", n, "duration_ms", time.Since(start).Milliseconds())
	return n, nil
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
	return &progressWriter{w: w, name: name, total: total, quiet: quiet, isTTY: isTTY}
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
