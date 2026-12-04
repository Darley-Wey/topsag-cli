//go:build !windows

package sshclient

import "os"

func openPrivateDownloadFile(dir *os.Root, name string) (*os.File, error) {
	return dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

func preserveDownloadPermissions(dst *os.File, _ *os.Root, _ string, existing os.FileInfo) error {
	return dst.Chmod(existing.Mode().Perm())
}
