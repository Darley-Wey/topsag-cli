//go:build !linux && !darwin && !windows

package sshclient

import (
	"errors"
	"os"
)

func clearDownloadACL(_ *os.File) error { return nil }

func copyDownloadACL(_ *os.File, _ *os.Root, _ string, _ os.FileInfo) error {
	return errors.New("this platform cannot preserve an existing download destination's ACL")
}
