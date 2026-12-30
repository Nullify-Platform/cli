//go:build !linux && !darwin && !windows

package daemon

// processStart does not know the start of a process on this system.
func processStart(int) (string, error) { return "", ErrUnsupportedPlatform }
