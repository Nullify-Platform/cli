package cmd

import (
	"errors"
	"os"
	"os/exec"
)

func execManager(path string, args, env []string) error {
	cmd := exec.Command(path, args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = os.Stdin, os.Stdout, os.Stderr, env
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return withExitCode(exit.ExitCode(), err)
	}
	return err
}
