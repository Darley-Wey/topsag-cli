package sshclient

import (
	"fmt"
	"os"
	"unsafe"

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

	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	// Protect the DACL from inheritance and grant access only to this user.
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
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
	if err := verifyPrivateDownloadACL(file, user.User.Sid); err != nil {
		_ = windows.CloseHandle(file)
		_ = dir.Remove(name)
		return nil, err
	}
	// Publication renames within this directory; the protected DACL moves with the file.
	return os.NewFile(uintptr(file), name), nil
}

func verifyPrivateDownloadACL(file windows.Handle, sid *windows.SID) error {
	sd, err := windows.GetSecurityInfo(file, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return fmt.Errorf("download file is not owned by the current user")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("download file ACL permits inheritance")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return fmt.Errorf("download file ACL is not private")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
		return fmt.Errorf("download file ACL grants access to another account")
	}
	return nil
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
	security, err := windows.GetSecurityInfo(windows.Handle(src.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := security.DACL()
	if err != nil {
		return err
	}
	// Use a protected DACL so Windows does not add broader inherited rights
	// from the temporary file's parent while applying the existing entries.
	return windows.SetSecurityInfo(windows.Handle(dst.Fd()), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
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

func publishDownloadDirectory(parent *os.Root, staged, target string) error {
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	file, err := openWindowsRelative(dir, staged, windows.DELETE, windows.FILE_DIRECTORY_FILE)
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
