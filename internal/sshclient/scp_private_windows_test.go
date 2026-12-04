package sshclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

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

func TestOverwriteKeepsWindowsDACLInheritance(t *testing.T) {
	location := t.TempDir()
	dir, err := os.OpenRoot(location)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	// An elevated token can create files owned by Administrators by default.
	// Choose the user's SID explicitly while inheriting the directory's DACL.
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	setParentDACL := func(extra string) {
		t.Helper()
		parentSecurity, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")" + extra)
		if err != nil {
			t.Fatal(err)
		}
		parentACL, _, err := parentSecurity.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(location, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, parentACL, nil); err != nil {
			t.Fatal(err)
		}
	}
	setParentDACL("(A;OICI;FR;;;AN)")
	security, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: security}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	name, err := windows.UTF16PtrFromString(filepath.Join(location, "existing"))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	daclState := func(name string) (bool, string) {
		t.Helper()
		f, err := dir.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		control, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		// SDDL prefixes include auto-inheritance flags that Windows may
		// recalculate. Compare entries and the protected bit separately.
		dacl := sd.String()
		entries := ""
		if start := strings.IndexByte(dacl, '('); start >= 0 {
			entries = dacl[start:]
		}
		// Inherit-only propagation flags apply to children, not this file.
		entries = strings.NewReplacer("OI", "", "CI", "", "NP", "").Replace(entries)
		return control&windows.SE_DACL_PROTECTED != 0, entries
	}
	protected, acl := daclState("existing")
	if protected {
		t.Fatal("test file did not inherit its DACL")
	}
	existing, err := dir.Lstat("existing")
	if err != nil {
		t.Fatal(err)
	}
	staged, err := openPrivateDownloadFile(dir, "staged")
	if err != nil {
		t.Fatal(err)
	}
	saveErr := preserveDownloadPermissions(staged, dir, "existing", existing)
	closeErr := staged.Close()
	if saveErr != nil || closeErr != nil {
		t.Fatalf("preserve DACL: %v, close: %v", saveErr, closeErr)
	}
	if err := dir.Rename("staged", "existing"); err != nil {
		t.Fatal(err)
	}
	gotProtected, gotACL := daclState("existing")
	if gotProtected != protected || gotACL != acl {
		t.Fatalf("replaced DACL %q (protected=%v), want %q (protected=%v)", gotACL, gotProtected, acl, protected)
	}

	// Change the parent DACL after the overwrite. The replacement should
	// update just like a newly created child of that directory.
	setParentDACL("")
	if err := dir.WriteFile("reference", nil, 0600); err != nil {
		t.Fatal(err)
	}
	gotProtected, gotACL = daclState("existing")
	wantProtected, wantACL := daclState("reference")
	if gotACL == acl || gotACL != wantACL || gotProtected != wantProtected {
		t.Fatalf("after parent change: replaced DACL %q (protected=%v), want %q (protected=%v)", gotACL, gotProtected, wantACL, wantProtected)
	}
}
