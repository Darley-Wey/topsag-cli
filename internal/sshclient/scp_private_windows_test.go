package sshclient

import (
	"os"
	"testing"

	"github.com/Darley-Wey/topsag-cli/v2/internal/fileaccess"
	"golang.org/x/sys/windows"
)

func TestPrivateDownloadACLRemainsAfterPublication(t *testing.T) {
	location := t.TempDir()
	dir, err := os.OpenRoot(location)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	f, err := openPrivateDownloadFile(dir, "staged")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	readACL := func(name string) string {
		t.Helper()
		f, err := dir.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := fileaccess.VerifyPrivateWindowsACL(windows.Handle(f.Fd()), user.User.Sid); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	before := readACL("staged")
	if err := dir.WriteFile("published", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dir.Rename("staged", "published"); err != nil {
		t.Fatal(err)
	}
	if after := readACL("published"); after != before {
		t.Fatalf("publication changed ACL: %q != %q", after, before)
	}
}
