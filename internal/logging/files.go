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
// When n <= 0, all lines are returned (up to a 16 MiB safety cap).
func ReadLastLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	const maxAllBytes = 16 << 20
	reader := bufio.NewReaderSize(f, 64*1024)

	if n <= 0 {
		var lines []string
		var total int64
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				total += int64(len(line))
				lines = append(lines, strings.TrimRight(line, "\r\n"))
				if total >= maxAllBytes {
					break
				}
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
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	var offset int64
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		if initialLines > 0 {
			lines, err := ReadLastLines(path, initialLines)
			if err != nil {
				return err
			}
			for _, line := range lines {
				if _, err := fmt.Fprintln(out, line); err != nil {
					return err
				}
			}
		}
		offset = info.Size()
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			info, err := os.Stat(path)
			if errors.Is(err, os.ErrNotExist) {
				offset = 0
				continue
			}
			if err != nil {
				return err
			}
			if info.Size() < offset {
				offset = 0
			}
			if info.Size() == offset {
				continue
			}
			n, err := copyFromOffset(path, offset, out)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					offset = 0
					continue
				}
				return err
			}
			offset += n
		}
	}
}

func copyFromOffset(path string, offset int64, out io.Writer) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	return io.Copy(out, f)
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
