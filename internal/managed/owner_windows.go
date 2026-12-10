//go:build windows

package managed

import (
	"fmt"
	"io/fs"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkOwner returns an error that wraps ErrUnsafe when path is not owned by Administrators or SYSTEM, when it has no
// access list, or when its access list gives write access to another user, see unsafeWriter.
func checkOwner(path string, _ fs.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%w: the owner of %s cannot be read: %w", ErrUnsafe, path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%w: the owner of %s cannot be read: %w", ErrUnsafe, path, err)
	}
	if !adminSID(owner.String()) {
		return fmt.Errorf("%w: it is owned by %s, not Administrators or SYSTEM", ErrUnsafe, owner)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: the access list of %s cannot be read: %w", ErrUnsafe, path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: it has no access list, so every user can write it", ErrUnsafe)
	}
	entries := make([]accessEntry, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%w: the access list of %s cannot be read: %w", ErrUnsafe, path, err)
		}
		e := accessEntry{mask: uint32(ace.Mask), flags: ace.Header.AceFlags, aceType: ace.Header.AceType}
		if e.aceType == accessAllowedACEType {
			e.sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		entries = append(entries, e)
	}
	if sid := unsafeWriter(entries); sid != "" {
		return fmt.Errorf("%w: %s can write it", ErrUnsafe, sid)
	}
	return nil
}
