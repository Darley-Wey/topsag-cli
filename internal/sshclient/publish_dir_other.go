//go:build !linux && !darwin && !windows

package sshclient

import (
	"fmt"
	"os"
)

func publishDownloadDirectory(_ *os.Root, _, _ string) error {
	return fmt.Errorf("this platform does not support publishing a directory without replacing an existing target")
}
