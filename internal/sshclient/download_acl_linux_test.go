package sshclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOverwriteKeepsPOSIXAccessACL(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	const attr = "system.posix_acl_access"
	// Linux ACL v2 layout: header, then tag, permission bits, and ID.
	var acl bytes.Buffer
	acl.Write(binary.LittleEndian.AppendUint32(nil, 2))
	for _, entry := range []struct {
		tag, mode uint16
		id        uint32
	}{
		{1, 6, ^uint32(0)}, {2, 4, uint32(os.Getuid()) + 1},
		{4, 0, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)},
	} {
		acl.Write(binary.LittleEndian.AppendUint16(nil, entry.tag))
		acl.Write(binary.LittleEndian.AppendUint16(nil, entry.mode))
		acl.Write(binary.LittleEndian.AppendUint32(nil, entry.id))
	}
	if err := unix.Setxattr(target, attr, acl.Bytes(), 0); errors.Is(err, unix.ENOTSUP) {
		t.Skip("test filesystem has no POSIX ACL support")
	} else if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	existing, err := root.Lstat("existing")
	if err != nil {
		t.Fatal(err)
	}
	stage, err := openPrivateDownloadFile(root, "staged")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if err := preserveDownloadPermissions(stage, root, "existing", existing); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, acl.Len())
	n, err := unix.Fgetxattr(int(stage.Fd()), attr, got)
	if err != nil || !bytes.Equal(got[:n], acl.Bytes()) {
		t.Fatalf("staged access ACL = %v, %v", got, err)
	}
}
