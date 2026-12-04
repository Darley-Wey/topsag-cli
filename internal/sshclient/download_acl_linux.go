package sshclient

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

var downloadACLAttributes = []string{"system.posix_acl_access", "system.nfs4_acl"}

func clearDownloadACL(file *os.File) error {
	for _, attr := range downloadACLAttributes {
		if err := unix.Fremovexattr(int(file.Fd()), attr); err != nil && !absentACL(err) {
			return fmt.Errorf("remove inherited download ACL: %w", err)
		}
	}
	return nil
}

func copyDownloadACL(dst *os.File, dir *os.Root, name string, existing os.FileInfo) error {
	parent, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	// O_PATH pins the inode and permits querying its ACL without reading data.
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	src := os.NewFile(uintptr(fd), name)
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !os.SameFile(existing, info) {
		return fmt.Errorf("could not verify the original download file before copying its ACL")
	}
	pinnedPath := fmt.Sprintf("/proc/self/fd/%d", src.Fd())
	for _, attr := range downloadACLAttributes {
		size, err := unix.Getxattr(pinnedPath, attr, nil)
		if absentACL(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read download destination ACL: %w", err)
		}
		value := make([]byte, size)
		count, err := unix.Getxattr(pinnedPath, attr, value)
		if err != nil {
			return fmt.Errorf("read download destination ACL: %w", err)
		}
		if count > len(value) {
			return fmt.Errorf("download destination ACL changed while reading it")
		}
		if err := unix.Fsetxattr(int(dst.Fd()), attr, value[:count], 0); err != nil {
			return fmt.Errorf("preserve download destination ACL: %w", err)
		}
	}
	return nil
}

func absentACL(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP)
}
