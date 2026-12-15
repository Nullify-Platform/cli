//go:build !windows

package cmd

import "syscall"

func execManager(path string, args, env []string) error {
	return syscall.Exec(path, args, env)
}
