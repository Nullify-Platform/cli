//go:build windows

package procports

const supported = false

func tree(int) ([]int, error) { return nil, ErrUnsupported }

func listening([]int) ([]int, error) { return nil, ErrUnsupported }
