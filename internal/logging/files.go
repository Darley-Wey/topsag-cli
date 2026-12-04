package logging

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FileInfo describes one managed daily log file (topsag-YYYY-MM-DD.log).
type FileInfo struct {
	Name string
	Path string
	Date time.Time
	Size int64
}

// ListDailyFiles lists managed topsag-YYYY-MM-DD.log files in dir, sorted ascending by date.
func ListDailyFiles(dir string) ([]FileInfo, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []FileInfo
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		d, ok := ParseDailyFileDate(entry.Name())
		if !ok {
			continue
		}
		var size int64
		if info, err := entry.Info(); err == nil {
			size = info.Size()
		}
		files = append(files, FileInfo{
			Name: entry.Name(),
			Path: filepath.Join(dir, entry.Name()),
			Date: d,
			Size: size,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Date.Before(files[j].Date)
	})
	return files, nil
}

// ResolveReadFile chooses the log file to inspect for show/tail commands.
// If explicitFile is set, it is returned directly. Otherwise if date (YYYY-MM-DD) is set,
// that day's managed file is selected. Otherwise the latest existing daily file is chosen,
// falling back to today's daily path if none exist yet.
func ResolveReadFile(dir, explicitFile, date string, now time.Time) (string, bool, error) {
	if explicitFile != "" {
		if strings.TrimSpace(date) != "" {
			return "", false, errors.New("--date cannot be combined with --log-file")
		}
		info, err := os.Stat(explicitFile)
		if errors.Is(err, os.ErrNotExist) {
			return explicitFile, false, nil
		}
		if err != nil {
			return "", false, err
		}
		if info.IsDir() {
			return "", false, fmt.Errorf("%q is a directory, not a log file", explicitFile)
		}
		return explicitFile, true, nil
	}
	if strings.TrimSpace(date) != "" {
		raw := strings.TrimSpace(date)
		t, err := time.Parse(dailyDateLayout, raw)
		if err != nil || t.Format(dailyDateLayout) != raw {
			return "", false, fmt.Errorf("invalid date %q (expected YYYY-MM-DD)", date)
		}
		p := DailyFilePath(dir, t)
		_, err = os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			return p, false, nil
		}
		if err != nil {
			return "", false, err
		}
		return p, true, nil
	}
	files, err := ListDailyFiles(dir)
	if err != nil {
		return "", false, err
	}
	if len(files) > 0 {
		return files[len(files)-1].Path, true, nil
	}
	return DailyFilePath(dir, now), false, nil
}

// ReadLastLines reads the last n lines of path (without trailing newlines).
// When n <= 0, all lines are returned, or an error if the file exceeds 16 MiB.
func ReadLastLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lines, err := readLastLines(f, n)
	if errors.Is(err, errLogTooLarge) {
		return nil, fmt.Errorf("%w; open %q directly to read the complete log", err, path)
	}
	return lines, err
}

var errLogTooLarge = errors.New("log file exceeds the 16 MiB limit for displaying all lines")

func readLastLines(r io.Reader, n int) ([]string, error) {
	const maxAllBytes = 16 << 20
	if n <= 0 {
		r = io.LimitReader(r, maxAllBytes+1)
	}
	reader := bufio.NewReaderSize(r, 64*1024)

	if n <= 0 {
		var lines []string
		var total int
		for {
			line, err := reader.ReadString('\n')
			total += len(line)
			if total > maxAllBytes {
				return nil, errLogTooLarge
			}
			if len(line) > 0 {
				lines = append(lines, strings.TrimRight(line, "\r\n"))
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
		}
		return lines, nil
	}

	ring := make([]string, n)
	count := 0
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			ring[count%n] = strings.TrimRight(line, "\r\n")
			count++
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if count == 0 {
		return nil, nil
	}
	if count < n {
		return ring[:count], nil
	}
	start := count % n
	result := make([]string, n)
	copy(result, ring[start:])
	copy(result[n-start:], ring[:start])
	return result, nil
}

// FollowFile prints the last initialLines of path (if it already exists) and then
// polls for newly appended bytes until ctx is canceled. Files are closed between polls
// so Windows processes can concurrently append or remove files without locking conflicts.
func FollowFile(ctx context.Context, path string, initialLines int, out io.Writer, pollInterval time.Duration) error {
	return followFile(ctx, func() string { return path }, initialLines, out, pollInterval)
}

// FollowDailyFile follows the current daily log and reads each new day's file from the start.
func FollowDailyFile(ctx context.Context, dir string, now func() time.Time, initialLines int, out io.Writer, pollInterval time.Duration) error {
	return followFile(ctx, func() string { return DailyFilePath(dir, now()) }, initialLines, out, pollInterval)
}

func followFile(ctx context.Context, currentPath func() string, initialLines int, out io.Writer, pollInterval time.Duration) error {
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	path := currentPath()
	position, err := writeInitialLines(path, initialLines, out)
	if err != nil {
		return err
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			nextPath := currentPath()
			position, err = copyAppended(path, position, out)
			if err != nil {
				return err
			}
			if nextPath != path {
				path = nextPath
				position, err = copyAppended(path, followPosition{}, out)
				if err != nil {
					return err
				}
			}
		}
	}
}

type followPosition struct {
	file   os.FileInfo
	offset int64
}

func writeInitialLines(path string, n int, out io.Writer) (followPosition, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return followPosition{}, nil
	}
	if err != nil {
		return followPosition{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return followPosition{}, err
	}
	if info.IsDir() {
		return followPosition{}, fmt.Errorf("%q is a directory, not a log file", path)
	}
	size := info.Size()
	if n > 0 {
		lines, err := readLastLines(io.NewSectionReader(f, 0, size), n)
		if err != nil {
			return followPosition{}, err
		}
		for _, line := range lines {
			if _, err := fmt.Fprintln(out, line); err != nil {
				return followPosition{}, err
			}
		}
	}
	return followPosition{file: info, offset: size}, nil
}

func copyAppended(path string, position followPosition, out io.Writer) (followPosition, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return followPosition{}, nil
	}
	if err != nil {
		return followPosition{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return followPosition{}, err
	}
	offset := position.offset
	if !os.SameFile(position.file, info) || info.Size() < offset {
		offset = 0
	}
	if info.Size() == offset {
		return followPosition{file: info, offset: offset}, nil
	}
	n, err := io.Copy(out, io.NewSectionReader(f, offset, info.Size()-offset))
	return followPosition{file: info, offset: offset + n}, err
}

// ClearDailyFiles deletes managed topsag-YYYY-MM-DD.log files in dir.
// If beforeDays <= 0, all managed daily files are removed.
// If beforeDays > 0, files whose date is strictly before (today - beforeDays) are removed.
func ClearDailyFiles(dir string, beforeDays int, now time.Time) (int, error) {
	files, err := ListDailyFiles(dir)
	if err != nil {
		return 0, err
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	cutoff := today.AddDate(0, 0, -beforeDays)

	removed := 0
	var errs []error
	for _, f := range files {
		if beforeDays > 0 && !f.Date.Before(cutoff) {
			continue
		}
		if err := os.Remove(f.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}
