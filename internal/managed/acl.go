package managed

// Windows access rights, access entry types and flags that the access list check uses.
const (
	fileWriteData       = 0x00000002
	fileAppendData      = 0x00000004
	fileWriteEA         = 0x00000010
	fileWriteAttributes = 0x00000100
	accessDelete        = 0x00010000
	writeDAC            = 0x00040000
	writeOwner          = 0x00080000
	genericAll          = 0x10000000
	genericWrite        = 0x40000000

	accessAllowedACEType = 0
	inheritOnlyACE       = 0x8
)

// writeAccess are the access rights that let a user change a file or its permissions.
const writeAccess uint32 = fileWriteData | fileAppendData | fileWriteEA | fileWriteAttributes | accessDelete | writeDAC |
	writeOwner | genericAll | genericWrite

// Well-known Windows SIDs.
const (
	administratorsSID = "S-1-5-32-544"
	localSystemSID    = "S-1-5-18"
	// trustedInstallerSID is the SID of the Windows Modules Installer service.
	trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	// creatorOwnerSID and creatorGroupSID only stand for the creator of a new child item. An entry with them does
	// not give access to the item that holds it.
	creatorOwnerSID = "S-1-3-0"
	creatorGroupSID = "S-1-3-1"
)

// accessEntry is one entry of a Windows access list.
type accessEntry struct {
	sid     string
	mask    uint32
	flags   uint8
	aceType uint8
}

// adminSID reports whether only an administrator can be sid: Administrators or SYSTEM.
func adminSID(sid string) bool {
	return sid == administratorsSID || sid == localSystemSID
}

// unsafeWriter returns the SID of the first allow entry that gives write access to the item to a user that is not
// Administrators, SYSTEM or TrustedInstaller, or "" when there is none. An inherit-only entry applies only to child
// items, and a CREATOR OWNER or CREATOR GROUP entry gives no access to the item, so both are skipped. Deny entries
// are not used to cancel allow entries, so the check is strict.
func unsafeWriter(entries []accessEntry) string {
	for _, e := range entries {
		switch {
		case e.aceType != accessAllowedACEType, e.mask&writeAccess == 0, e.flags&inheritOnlyACE != 0:
		case adminSID(e.sid), e.sid == trustedInstallerSID, e.sid == creatorOwnerSID, e.sid == creatorGroupSID:
		default:
			return e.sid
		}
	}
	return ""
}
