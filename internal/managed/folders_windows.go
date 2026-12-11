//go:build windows

package managed

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// windowsFolders returns the Program Files and ProgramData folders from the system, not from the environment, so
// that a user cannot move them with %ProgramFiles% or %ProgramData%.
func windowsFolders() (programFiles, programData string, err error) {
	programFiles, err = windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", "", fmt.Errorf("find the Program Files folder: %w", err)
	}
	programData, err = windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", "", fmt.Errorf("find the ProgramData folder: %w", err)
	}
	return programFiles, programData, nil
}
