//go:build windows

package procports

func tree(int) ([]int, error) { return nil, ErrUnsupported }

func listening([]int) ([]int, error) { return nil, ErrUnsupported }
