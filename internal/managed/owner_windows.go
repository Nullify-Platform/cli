//go:build windows

package managed

import (
	"fmt"
	"io/fs"
	"unsafe"

	"golang.org/x/sys/windows"
)

// writeAccess are the access rights that let a user change a file or its permissions.
const writeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | windows.GENERIC_WRITE | windows.GENERIC_ALL

// adminSIDs are the owners that only an administrator can be.
var adminSIDs = []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinLocalSystemSid}

// checkOwner returns an error that wraps ErrUnsafe when path is not owned by Administrators or SYSTEM, when it has no
// access list, or when an allow entry of its access list gives write access to a user that is not Administrators,
// SYSTEM or TrustedInstaller. Deny entries are not used to cancel allow entries, so the check is strict.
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
	if !isAdmin(owner) {
		return fmt.Errorf("%w: it is owned by %s, not Administrators or SYSTEM", ErrUnsafe, owner)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: the access list of %s cannot be read: %w", ErrUnsafe, path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: it has no access list, so every user can write it", ErrUnsafe)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%w: the access list of %s cannot be read: %w", ErrUnsafe, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask&writeAccess == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isAdmin(sid) || sid.String() == trustedInstaller {
			continue
		}
		return fmt.Errorf("%w: %s can write it", ErrUnsafe, sid)
	}
	return nil
}

// trustedInstaller is the SID of the Windows Modules Installer service.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func isAdmin(sid *windows.SID) bool {
	for _, t := range adminSIDs {
		if sid.IsWellKnown(t) {
			return true
		}
	}
	return false
}
