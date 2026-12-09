//go:build windows

package localtools

// Windows opens do not wait for pipes in the same way, and the checks after the open find a link or a changed file.
const (
	openNoWait = 0
	openNoLink = 0
)
