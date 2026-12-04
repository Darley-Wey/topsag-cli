//go:build !windows

package sshclient

import (
	"fmt"
	"os"
	"syscall"
)

func openPrivateDownloadFile(dir *os.Root, name string) (*os.File, error) {
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if err := clearDownloadACL(file); err != nil {
		_ = file.Close()
		_ = dir.Remove(name)
		return nil, err
	}
	return file, nil
}

func preserveDownloadPermissions(dst *os.File, dir *os.Root, name string, existing os.FileInfo) error {
	current, err := dst.Stat()
	if err != nil {
		return err
	}
	before, ok := existing.Sys().(*syscall.Stat_t)
	after, known := current.Sys().(*syscall.Stat_t)
	if !ok || !known {
		return fmt.Errorf("could not verify the original file ownership")
	}
	if before.Uid != after.Uid || before.Gid != after.Gid {
		if err := dst.Chown(int(before.Uid), int(before.Gid)); err != nil {
			return fmt.Errorf("preserve download file ownership: %w", err)
		}
	}
	if err := dst.Chmod(existing.Mode().Perm()); err != nil {
		return err
	}
	return copyDownloadACL(dst, dir, name, existing)
}

func setDownloadDirectoryMode(parent *os.Root, name string, mode os.FileMode) error {
	return parent.Chmod(name, mode)
}
