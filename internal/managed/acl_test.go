package managed

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnsafeWriter(t *testing.T) {
	const (
		users        = "S-1-5-32-545"
		fullControl  = 0x001F01FF
		readExecute  = 0x001200A9
		containerAce = 0x2
		objectAce    = 0x1
	)
	programFiles := []accessEntry{
		{sid: trustedInstallerSID, mask: fullControl},
		{sid: localSystemSID, mask: fullControl},
		{sid: administratorsSID, mask: fullControl},
		{sid: users, mask: readExecute},
	}

	tests := []struct {
		name    string
		entries []accessEntry
		want    string
	}{
		{name: "a folder under Program Files with the inherit-only CREATOR OWNER entry",
			entries: append(programFiles, accessEntry{sid: creatorOwnerSID, mask: genericAll, flags: inheritOnlyACE | containerAce | objectAce}),
			want:    ""},
		{name: "an inherit-only entry that gives users write access to child items",
			entries: append(programFiles, accessEntry{sid: users, mask: fullControl, flags: inheritOnlyACE | containerAce | objectAce}),
			want:    ""},
		{name: "a CREATOR GROUP entry that is not inherit-only",
			entries: append(programFiles, accessEntry{sid: creatorGroupSID, mask: fullControl}),
			want:    ""},
		{name: "users can write the item",
			entries: append(programFiles, accessEntry{sid: users, mask: fileWriteData, flags: containerAce | objectAce}),
			want:    users},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, unsafeWriter(tt.entries))
		})
	}
}
