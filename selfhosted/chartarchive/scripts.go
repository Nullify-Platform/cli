// Package chartarchive reads the operator scripts of a verified Nullify chart.
package chartarchive

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ExtractScripts writes only the known operator scripts into an empty temporary directory.
func ExtractScripts(archive, dir string) error {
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

	scripts := filepath.Join(dir, "scripts")
	if err := os.Mkdir(scripts, 0o700); err != nil {
		return fmt.Errorf("create chart scripts directory: %w", err)
	}

	reader := tar.NewReader(stream)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read chart archive: %w", err)
		}

		switch header.Name {
		case "nullify/scripts/export-secrets.sh", "nullify/scripts/uninstall-purge.sh", "nullify/scripts/lib.sh":
		default:
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size > 1<<20 {
			return fmt.Errorf("invalid operator script %q", header.Name)
		}

		path := filepath.Join(scripts, filepath.Base(header.Name))
		if err := writeScript(path, reader); err != nil {
			return fmt.Errorf("extract %q: %w", header.Name, err)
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
