package sshclient

import (
	"fmt"
	"os"

	"github.com/Darley-Wey/topsag-cli/v2/internal/fileaccess"
)

func clearDownloadACL(file *os.File) error {
	acl, err := fileaccess.ReadDarwinACL(file)
	if err != nil || len(acl) == 0 {
		return err
	}
	return fileaccess.WriteDarwinACL(file, nil)
}

func copyDownloadACL(dst *os.File, dir *os.Root, name string, existing os.FileInfo) error {
	src, err := dir.Open(name)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !os.SameFile(existing, info) {
		return fmt.Errorf("could not verify the original download file before copying its ACL")
	}
	acl, err := fileaccess.ReadDarwinACL(src)
	if err != nil || len(acl) == 0 {
		return err
	}
	return fileaccess.WriteDarwinACL(dst, acl)
}
