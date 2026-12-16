package toolchain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const pinFile = ".nullify-tools.json"

var errPins = errors.New("invalid .nullify-tools.json, use an object of tool names and exact version strings")

func projectPins(dir string) (map[string]string, error) {
	if dir == "" {
		return nil, nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for current := abs; ; current = filepath.Dir(current) {
		_, err := os.Lstat(filepath.Join(current, ".git"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if current == abs || err == nil {
			pins, e := readPins(filepath.Join(current, pinFile))
			if !errors.Is(e, os.ErrNotExist) {
				return pins, e
			}
		}
		if err == nil || current == filepath.Dir(current) {
			return nil, nil
		}
	}
}

func readPins(path string) (map[string]string, error) {
	const limit = 64 << 10
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errPins
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errPins
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errPins
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, errPins
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errPins
	}
	pins := make(map[string]string)
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok || !toolName.MatchString(name) || pins[name] != "" {
			return nil, errPins
		}
		var version string
		if dec.Decode(&version) != nil || len(version) > 64 || !ruleVersionPattern.MatchString(version) {
			return nil, errPins
		}
		pins[name] = version
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errPins
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errPins
	}
	return pins, nil
}
