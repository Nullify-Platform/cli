//go:build !unix

package lib

import "os"

// openNoWait opens a file to read. These systems have no named pipes in the file system. A file that changed into
// a symbolic link after the check is refused after it is opened, because it is not the same file.
func openNoWait(path string, _ bool) (*os.File, error) {
	return os.Open(path)
}
