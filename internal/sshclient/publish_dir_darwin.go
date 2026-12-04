package sshclient

import (
	"os"

	"golang.org/x/sys/unix"
)

func publishDownloadDirectory(parent *os.Root, staged, target string) error {
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.RenameatxNp(int(dir.Fd()), staged, int(dir.Fd()), target, unix.RENAME_EXCL)
}
