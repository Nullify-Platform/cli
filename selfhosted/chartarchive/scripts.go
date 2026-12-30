// Package chartarchive reads the operator scripts and the files of a verified Nullify chart.
package chartarchive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrNoFile is returned when a chart has no file with the name.
var ErrNoFile = errors.New("the chart does not have this file")

const (
	chartRoot    = "nullify/"
	maxFileBytes = 1 << 20
)

// operatorScripts are the files of the chart that the CLI runs or gives to a tool on the machine of the operator.
var operatorScripts = []string{
	"scripts/export-secrets.sh", "scripts/uninstall-purge.sh", "scripts/lib.sh",
	"scripts/jira-app.sh", "scripts/jira-app/package.json", "scripts/jira-app/manifest.yml",
}

// ReadFile returns the regular file name of the chart archive, by its path in the chart, such as
// files/catalog.json. It returns ErrNoFile when the chart has none.
func ReadFile(archive, name string) ([]byte, error) {
	var content []byte
	found := false
	err := walk(archive, func(header *tar.Header, reader io.Reader) error {
		if header.Name != chartRoot+name {
			return nil
		}
		if header.Typeflag != tar.TypeReg || header.Size > maxFileBytes {
			return fmt.Errorf("invalid chart file %q", header.Name)
		}
		var err error
		content, err = io.ReadAll(reader)
		found = true
		return err
	})
	if err == nil && !found {
		err = fmt.Errorf("%w: %s", ErrNoFile, name)
	}
	return content, err
}

// ExtractScripts writes only the known operator scripts into an empty temporary directory.
func ExtractScripts(archive, dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "scripts", "jira-app"), 0o700); err != nil {
		return fmt.Errorf("create chart scripts directory: %w", err)
	}
	return walk(archive, func(header *tar.Header, reader io.Reader) error {
		name := strings.TrimPrefix(header.Name, chartRoot)
		if name == header.Name || !slices.Contains(operatorScripts, name) {
			return nil
		}
		if header.Typeflag != tar.TypeReg || header.Size > maxFileBytes {
			return fmt.Errorf("invalid operator script %q", header.Name)
		}
		if err := writeScript(filepath.Join(dir, filepath.FromSlash(name)), reader); err != nil {
			return fmt.Errorf("extract %q: %w", header.Name, err)
		}
		return nil
	})
}

// walk calls visit for each entry of the chart archive, then reads the archive to its end, so that a damaged one
// fails.
func walk(archive string, visit func(*tar.Header, io.Reader) error) error {
	file, err := os.Open(archive)
	if err != nil {
		return fmt.Errorf("open chart archive: %w", err)
	}
	defer func() { _ = file.Close() }()
	stream, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open compressed chart: %w", err)
	}
	defer func() { _ = stream.Close() }()

	reader := tar.NewReader(stream)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read chart archive: %w", err)
		}
		if err := visit(header, reader); err != nil {
			return err
		}
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return fmt.Errorf("verify compressed chart: %w", err)
	}
	return nil
}

func writeScript(path string, contents io.Reader) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, contents)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}
