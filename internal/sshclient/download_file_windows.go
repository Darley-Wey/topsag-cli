package sshclient

import (
	"fmt"
	"os"
	"unsafe"

	"github.com/Darley-Wey/topsag-cli/v2/internal/fileaccess"
	"golang.org/x/sys/windows"
)

func openPrivateDownloadFile(dir *os.Root, name string) (*os.File, error) {
	f, err := createPrivateDownloadFile(dir, name)
	if err != nil {
		return nil, fmt.Errorf("cannot create a private download file on Windows: %w", err)
	}
	return f, nil
}

func createPrivateDownloadFile(dir *os.Root, name string) (*os.File, error) {
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()

	var flags uint32
	handle := windows.Handle(parent.Fd())
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return nil, err
	}
	if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, fmt.Errorf("destination filesystem does not support persistent ACLs")
	}

	sd, sid, err := fileaccess.PrivateWindowsDescriptor()
	if err != nil {
		return nil, err
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory:      handle,
		ObjectName:         objectName,
		Attributes:         windows.OBJ_DONT_REPARSE,
		SecurityDescriptor: sd,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var file windows.Handle
	err = windows.NtCreateFile(&file, windows.FILE_GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC, &attrs, &windows.IO_STATUS_BLOCK{},
		nil, windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	// Verify the filesystem honored the descriptor before returning a writable file.
	if err := fileaccess.VerifyPrivateWindowsACL(file, sid); err != nil {
		_ = windows.CloseHandle(file)
		_ = dir.Remove(name)
		return nil, err
	}
	// Publication renames within this directory; the protected DACL moves with the file.
	return os.NewFile(uintptr(file), name), nil
}

func preserveDownloadPermissions(dst *os.File, dir *os.Root, name string, existing os.FileInfo) error {
	parent, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	src, err := openWindowsRelative(parent, name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer src.Close()
	opened, err := src.Stat()
	if err != nil || !os.SameFile(opened, existing) {
		return fmt.Errorf("could not verify the original download destination")
	}
	security, err := windows.GetSecurityInfo(windows.Handle(src.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := security.Owner()
	if err != nil {
		return err
	}
	stagedSecurity, err := windows.GetSecurityInfo(windows.Handle(dst.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	stagedOwner, _, err := stagedSecurity.Owner()
	if err != nil {
		return err
	}
	if owner == nil || stagedOwner == nil || !owner.Equals(stagedOwner) {
		return fmt.Errorf("cannot replace a Windows download owned by another user")
	}
	dacl, _, err := security.DACL()
	if err != nil {
		return err
	}
	control, _, err := security.Control()
	if err != nil {
		return err
	}
	inheritance := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		inheritance = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	// Restore whether this file inherits access rules from its parent as well
	// as its current entries. The staging and destination share that parent.
	handle := windows.Handle(dst.Fd())
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|inheritance, nil, nil, dacl, nil); err != nil {
		return err
	}
	applied, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	appliedControl, _, err := applied.Control()
	if err != nil {
		return err
	}
	if appliedControl&windows.SE_DACL_PROTECTED != control&windows.SE_DACL_PROTECTED {
		return fmt.Errorf("could not preserve the Windows download's DACL inheritance")
	}
	return nil
}

// Unix directory modes have no Windows equivalent. The protected ACL of
// each new file controls access to downloaded data on this platform.
func setDownloadDirectoryMode(_ *os.Root, _ string, _ os.FileMode) error {
	return nil
}

func openWindowsRelative(parent *os.File, name string, access, options uint32) (*os.File, error) {
	object, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(parent.Fd()), ObjectName: object,
		Attributes: windows.OBJ_DONT_REPARSE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE, &attrs, &windows.IO_STATUS_BLOCK{},
		nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

func publishNewDownload(parent *os.Root, staged, target string) error {
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	file, err := openWindowsRelative(dir, staged, windows.DELETE, 0)
	if err != nil {
		return err
	}
	defer file.Close()

	var rename struct {
		ReplaceIfExists uint32
		RootDirectory   windows.Handle
		FileNameLength  uint32
		FileName        [windows.MAX_LONG_PATH]uint16
	}
	name, err := windows.UTF16FromString(target)
	if err != nil {
		return err
	}
	if len(name) > len(rename.FileName) {
		return fmt.Errorf("download destination name is too long")
	}
	rename.RootDirectory = windows.Handle(dir.Fd())
	rename.FileNameLength = uint32(2 * (len(name) - 1))
	copy(rename.FileName[:], name)
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&rename)), uint32(unsafe.Offsetof(rename.FileName))+rename.FileNameLength, windows.FileRenameInformation)
}
