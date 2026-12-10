//go:build !windows

package managed

// windowsFolders returns the standard Program Files and ProgramData folders. Only a Windows system can tell where
// they are, so on other systems it returns the default places.
func windowsFolders() (programFiles, programData string, err error) {
	return `C:\Program Files`, `C:\ProgramData`, nil
}
