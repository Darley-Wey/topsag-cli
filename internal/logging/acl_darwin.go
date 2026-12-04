package logging

import (
	"fmt"
	"os"

	"github.com/Darley-Wey/topsag-cli/v2/internal/fileaccess"
)

func checkLogACL(file *os.File) error {
	acl, err := fileaccess.ReadDarwinACL(file)
	if err != nil {
		return err
	}
	if len(acl) != 0 {
		return fmt.Errorf("log file %q has an extended access control list", file.Name())
	}
	return nil
}
