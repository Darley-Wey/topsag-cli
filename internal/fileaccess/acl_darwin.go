package fileaccess

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ReadDarwinACL reads the extended ACL from an open file.
func ReadDarwinACL(file *os.File) ([]byte, error) {
	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	buf := make([]byte, 8192)
	_, _, errno := syscall.Syscall6(unix.SYS_FGETATTRLIST, file.Fd(), uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errors.Is(errno, unix.ENOTSUP) {
		return nil, nil
	}
	if errno != 0 {
		return nil, fmt.Errorf("read macOS file ACL: %w", errno)
	}
	// The response is its size, then attrreference_t (offset and length),
	// then the opaque file-security record used by fsetattrlist.
	total := int(binary.NativeEndian.Uint32(buf[:4]))
	offset := int(int32(binary.NativeEndian.Uint32(buf[4:8]))) + 4
	length := int(binary.NativeEndian.Uint32(buf[8:12]))
	if length == 0 && total >= 12 && total <= len(buf) {
		return nil, nil
	}
	if total > len(buf) || offset < 12 || length < 0 || offset > total || length > total-offset {
		return nil, fmt.Errorf("invalid macOS file ACL data")
	}
	return buf[offset : offset+length], nil
}

// WriteDarwinACL applies a new ACL, or clears it when acl is empty.
func WriteDarwinACL(file *os.File, acl []byte) error {
	if len(acl) == 0 {
		// A kauth_filesec record with no entries removes an inherited ACL.
		const fileSecMagic = 0x012cc16d
		const noACL = ^uint32(0)
		acl = make([]byte, 44)
		binary.NativeEndian.PutUint32(acl[:4], fileSecMagic)
		binary.NativeEndian.PutUint32(acl[36:40], noACL)
	}
	const refSize = 8
	buf := make([]byte, refSize+len(acl))
	binary.NativeEndian.PutUint32(buf[:4], refSize)
	binary.NativeEndian.PutUint32(buf[4:8], uint32(len(acl)))
	copy(buf[refSize:], acl)

	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	_, _, errno := syscall.Syscall6(unix.SYS_FSETATTRLIST, file.Fd(), uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return fmt.Errorf("apply macOS file ACL: %w", errno)
	}
	return nil
}
