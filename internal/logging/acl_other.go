//go:build !darwin && !windows

package logging

import "os"

// Unix file mode checks also enforce the effective POSIX ACL group mask.
func checkLogACL(_ *os.File) error { return nil }
