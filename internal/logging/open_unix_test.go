//go:build !windows

package logging

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLogWriterRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		h, err := Setup(Options{File: path})
		if h != nil {
			_ = h.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted a FIFO as a log file")
		}
	case <-time.After(time.Second):
		// Release a blocked writer before failing a regression.
		f, _ := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if f != nil {
			defer f.Close()
		}
		t.Fatal("blocked opening a FIFO")
	}
}
