package logging

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"github.com/Darley-Wey/topsag-cli/v2/internal/fileaccess"
	"golang.org/x/sys/windows"
)

func openPrivateLog(path string) (*os.File, error) {
	full, err := windows.FullPath(path)
	if err != nil {
		return nil, err
	}
	if len(full) >= 248 {
		switch {
		case strings.HasPrefix(full, `\\?\`) || strings.HasPrefix(full, `\\.\`):
		case strings.HasPrefix(full, `\\`):
			full = `\\?\UNC\` + full[2:]
		default:
			full = `\\?\` + full
		}
	}
	name, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return nil, err
	}
	security, sid, err := fileaccess.PrivateWindowsDescriptor()
	if err != nil {
		return nil, err
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: security}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	handle, err := windows.CreateFile(name, windows.FILE_APPEND_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, &attrs, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := fileaccess.VerifyPrivateWindowsACL(handle, sid); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("log file %q must be private: %w", path, err)
	}
	return os.NewFile(uintptr(handle), path), nil
}
