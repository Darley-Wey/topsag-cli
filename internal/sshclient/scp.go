package sshclient

import (
	"context"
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

	"github.com/Darley-Wey/topsag-ssh/v2/internal/logging"
	"github.com/Darley-Wey/topsag-ssh/v2/internal/topsag"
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
	Direction   CopyDirection
	LocalPath   string
	RemotePath  string
	Recursive   bool
	Quiet       bool
	Timeout     time.Duration
	KnownHosts  string
	AcceptNew   bool
	ConfirmHost func(string) (bool, error)
	Stderr      io.Writer
	Logger      *slog.Logger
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
		Timeout:     o.Timeout,
		KnownHosts:  o.KnownHosts,
		AcceptNew:   o.AcceptNew,
		ConfirmHost: o.ConfirmHost,
		Logger:      logger,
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
	localClean := filepath.Clean(o.LocalPath)
	info, err := os.Stat(localClean)
	if err != nil {
		return res, err
	}
	remoteResolved, expectDir, err := resolveRemotePath(sc, o.RemotePath)
	if err != nil {
		return res, err
	}

	if info.IsDir() {
		if !o.Recursive {
			return res, fmt.Errorf("%s is a directory; use -r to copy directories", o.LocalPath)
		}
		remoteRoot := remoteResolved
		if expectDir {
			remoteRoot = path.Join(remoteResolved, filepath.Base(localClean))
		} else if remoteInfo, statErr := sc.Stat(remoteResolved); statErr == nil {
			if !remoteInfo.IsDir() {
				return res, fmt.Errorf("remote destination %s is not a directory", o.RemotePath)
			}
			remoteRoot = path.Join(remoteResolved, filepath.Base(localClean))
		}

		if err := sc.MkdirAll(remoteRoot); err != nil {
			return res, fmt.Errorf("create remote directory %s: %w", remoteRoot, err)
		}
		err = filepath.WalkDir(localClean, func(localEntry string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(localClean, localEntry)
			if err != nil {
				return err
			}
			remoteDst := remoteRoot
			if rel != "." {
				remoteDst = path.Join(remoteRoot, filepath.ToSlash(rel))
			}
			entryInfo, err := os.Stat(localEntry)
			if err != nil {
				return err
			}
			if entryInfo.IsDir() {
				if err := sc.MkdirAll(remoteDst); err != nil {
					return fmt.Errorf("create remote directory %s: %w", remoteDst, err)
				}
				return nil
			}
			if !entryInfo.Mode().IsRegular() {
				return fmt.Errorf("unsupported non-regular file %s", localEntry)
			}
			n, err := uploadFile(ctx, sc, localEntry, remoteDst, entryInfo, o, logger)
			if err != nil {
				return err
			}
			res.Files++
			res.Bytes += n
			return nil
		})
		return res, err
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

	n, err := uploadFile(ctx, sc, localClean, remoteDst, info, o, logger)
	if err != nil {
		return res, err
	}
	res.Files = 1
	res.Bytes = n
	return res, nil
}

func uploadFile(ctx context.Context, sc *sftp.Client, localPath, remotePath string, info os.FileInfo, o CopyOptions, logger *slog.Logger) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	src, err := os.Open(localPath)
	if err != nil {
		return 0, err
	}
	defer src.Close()

	dst, err := sc.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return 0, fmt.Errorf("open remote file %s: %w", remotePath, err)
	}

	prog := newProgressWriter(o.Stderr, filepath.Base(localPath), info.Size(), o.Quiet)
	n, copyErr := io.Copy(dst, io.TeeReader(src, prog))
	closeErr := dst.Close()
	if copyErr != nil {
		prog.abort()
		return n, fmt.Errorf("upload %s: %w", localPath, copyErr)
	}
	if closeErr != nil {
		prog.abort()
		return n, fmt.Errorf("close remote file %s: %w", remotePath, closeErr)
	}
	prog.finish(n)

	if perm := info.Mode().Perm(); perm != 0 {
		if err := sc.Chmod(remotePath, perm); err != nil {
			logger.Debug("sftp chmod skipped", "remote_path", remotePath, "err", err)
		}
	}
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

	localExpectDir := strings.HasSuffix(o.LocalPath, "/") || strings.HasSuffix(o.LocalPath, string(os.PathSeparator)) || o.LocalPath == "." || o.LocalPath == ".."
	localClean := filepath.Clean(o.LocalPath)

	if remoteInfo.IsDir() {
		if !o.Recursive {
			return res, fmt.Errorf("%s is a remote directory; use -r to copy directories", o.RemotePath)
		}
		remoteBase := path.Base(remoteResolved)
		if remoteBase == "/" || remoteBase == "." || remoteBase == "" {
			remoteBase = "remote"
		}
		localRoot := localClean
		if localExpectDir {
			localRoot = filepath.Join(localClean, remoteBase)
		} else if localInfo, statErr := os.Stat(localClean); statErr == nil {
			if !localInfo.IsDir() {
				return res, fmt.Errorf("local destination %s is not a directory", o.LocalPath)
			}
			localRoot = filepath.Join(localClean, remoteBase)
		}
		localRootAbs, err := filepath.Abs(localRoot)
		if err != nil {
			return res, err
		}
		if err := os.MkdirAll(localRootAbs, 0755); err != nil {
			return res, err
		}

		walker := sc.Walk(remoteResolved)
		for walker.Step() {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if err := walker.Err(); err != nil {
				return res, err
			}
			remoteEntry := walker.Path()
			rel, err := relativePOSIX(remoteResolved, remoteEntry)
			if err != nil {
				return res, err
			}
			localDst, err := safeJoinLocal(localRootAbs, rel)
			if err != nil {
				return res, err
			}
			st := walker.Stat()
			if st == nil {
				continue
			}
			if st.IsDir() {
				if err := os.MkdirAll(localDst, 0755); err != nil {
					return res, err
				}
				continue
			}
			if !st.Mode().IsRegular() {
				logger.Debug("sftp skipping non-regular remote entry", "mode", st.Mode().String())
				continue
			}
			if err := os.MkdirAll(filepath.Dir(localDst), 0755); err != nil {
				return res, err
			}
			n, err := downloadFile(ctx, sc, remoteEntry, localDst, st, o, logger)
			if err != nil {
				return res, err
			}
			res.Files++
			res.Bytes += n
		}
		return res, nil
	}

	if !remoteInfo.Mode().IsRegular() {
		return res, fmt.Errorf("unsupported non-regular remote file %s", o.RemotePath)
	}
	localDst := localClean
	if localExpectDir {
		if err := os.MkdirAll(localClean, 0755); err != nil {
			return res, err
		}
		localDst = filepath.Join(localClean, path.Base(remoteResolved))
	} else if localInfo, statErr := os.Stat(localClean); statErr == nil && localInfo.IsDir() {
		localDst = filepath.Join(localClean, path.Base(remoteResolved))
	}

	n, err := downloadFile(ctx, sc, remoteResolved, localDst, remoteInfo, o, logger)
	if err != nil {
		return res, err
	}
	res.Files = 1
	res.Bytes = n
	return res, nil
}

func downloadFile(ctx context.Context, sc *sftp.Client, remotePath, localPath string, remoteInfo os.FileInfo, o CopyOptions, logger *slog.Logger) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	src, err := sc.Open(remotePath)
	if err != nil {
		return 0, fmt.Errorf("open remote file %s: %w", remotePath, err)
	}
	defer src.Close()

	perm := os.FileMode(0644)
	if remoteInfo != nil && remoteInfo.Mode().Perm() != 0 {
		perm = remoteInfo.Mode().Perm()
	}
	dst, err := os.OpenFile(localPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return 0, err
	}

	var total int64
	if remoteInfo != nil {
		total = remoteInfo.Size()
	}
	prog := newProgressWriter(o.Stderr, path.Base(remotePath), total, o.Quiet)
	n, copyErr := io.Copy(dst, io.TeeReader(src, prog))
	closeErr := dst.Close()
	if copyErr != nil {
		prog.abort()
		return n, fmt.Errorf("download %s: %w", remotePath, copyErr)
	}
	if closeErr != nil {
		prog.abort()
		return n, closeErr
	}
	prog.finish(n)
	logger.Debug("sftp downloaded file", "bytes", n, "duration_ms", time.Since(start).Milliseconds())
	return n, nil
}

func relativePOSIX(base, target string) (string, error) {
	base = path.Clean(base)
	target = path.Clean(target)
	if target == base {
		return ".", nil
	}
	prefix := base
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("remote path %q escaped root %q", target, base)
	}
	rel := strings.TrimPrefix(target, prefix)
	if rel == "" {
		return ".", nil
	}
	return rel, nil
}

func safeJoinLocal(rootAbs, relPOSIX string) (string, error) {
	if relPOSIX == "." || relPOSIX == "" {
		return rootAbs, nil
	}
	if strings.HasPrefix(relPOSIX, "/") || strings.ContainsRune(relPOSIX, '\x00') {
		return "", fmt.Errorf("unsafe remote relative path %q", relPOSIX)
	}
	parts := strings.Split(relPOSIX, "/")
	for _, p := range parts {
		if p == ".." {
			return "", fmt.Errorf("unsafe remote relative path %q", relPOSIX)
		}
	}
	candidate := filepath.Join(rootAbs, filepath.FromSlash(relPOSIX))
	relCheck, err := filepath.Rel(rootAbs, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
		return "", errors.New("remote path escapes local destination directory")
	}
	return candidate, nil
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
