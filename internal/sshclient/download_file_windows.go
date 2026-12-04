package sshclient

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivateDownloadFile(dir *os.Root, name string) (*os.File, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// Install a protected, owner-only DACL atomically with creation. A
	// filesystem without ACL support must fail before we write any contents.
	dacl := "D:P(A;;FA;;;" + user.User.Sid.String() + ")"
	security, err := windows.SecurityDescriptorFromString(dacl)
	if err != nil {
		return nil, err
	}
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory:      windows.Handle(parent.Fd()),
		ObjectName:         objectName,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: security,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC|windows.SYNCHRONIZE,
		&attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || !ownerOnlyDACL(actual, user.User.Sid) {
		_ = windows.CloseHandle(handle)
		_ = dir.Remove(name)
		return nil, fmt.Errorf("could not verify a private ACL on the download staging file")
	}
	return os.NewFile(uintptr(handle), name), nil
}

func ownerOnlyDACL(security *windows.SECURITY_DESCRIPTOR, owner *windows.SID) bool {
	control, _, err := security.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, err := security.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	allowed := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	return owner.Equals(allowed)
}

func preserveDownloadPermissions(dst *os.File, dir *os.Root, name string, existing os.FileInfo) error {
	src, err := dir.Open(name)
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
