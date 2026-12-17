package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// InfraDir is the top directory of the Terraform module archive, and the directory that UnpackInfra
	// writes.
	InfraDir        = "infra"
	maxInfraEntries = 10_000
	maxInfraBytes   = 64 << 20
)

var errInfraTooLarge = fmt.Errorf("%w: it unpacks to more than %d MiB or %d entries", ErrBadInfra, maxInfraBytes>>20, maxInfraEntries)

// UnpackedInfra says where UnpackInfra left the Terraform modules of a release.
type UnpackedInfra struct {
	// Dir holds the modules of the release.
	Dir string
	// Kept is the infra directory that has other content and that UnpackInfra did not change, or empty.
	Kept string
	// Unchanged is true when Dir already had every file of the release.
	Unchanged bool
}

// UnpackInfra unpacks the Terraform module archive of version into dir/infra. The caller checks the digest of
// archive first. It changes no existing file: when dir/infra does not have the modules of this release, they
// go to dir/infra-<version>. It returns ErrInfraExists when that directory also has other content.
func UnpackInfra(archive []byte, version, dir string) (UnpackedInfra, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return UnpackedInfra{}, fmt.Errorf("create %s: %w", dir, err)
	}
	staging, err := os.MkdirTemp(dir, ".nullify-infra-")
	if err != nil {
		return UnpackedInfra{}, fmt.Errorf("create a staging directory: %w", err)
	}
	defer os.RemoveAll(staging)
	if err := extractInfra(archive, staging); err != nil {
		return UnpackedInfra{}, err
	}

	kept := ""
	for _, name := range []string{InfraDir, InfraDir + "-" + version} {
		target := filepath.Join(dir, name)
		_, err := os.Lstat(target)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Rename(staging, target); err != nil {
				return UnpackedInfra{}, fmt.Errorf("move the Terraform modules to %s: %w", target, err)
			}
			return UnpackedInfra{Dir: target, Kept: kept}, nil
		}
		if err != nil {
			return UnpackedInfra{}, err
		}

		same, err := hasFiles(target, staging)
		if err != nil {
			return UnpackedInfra{}, err
		}
		if same {
			return UnpackedInfra{Dir: target, Kept: kept, Unchanged: true}, nil
		}
		if kept == "" {
			kept = target
		}
	}
	return UnpackedInfra{}, fmt.Errorf("%w: %s and %s-%s have other content, and nothing was changed; move one of them, or give another --dir",
		ErrInfraExists, kept, kept, version)
}

func extractInfra(archive []byte, staging string) error {
	unzipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadInfra, err)
	}
	root, err := os.OpenRoot(staging)
	if err != nil {
		return fmt.Errorf("open %s: %w", staging, err)
	}
	defer root.Close()

	limited := &io.LimitedReader{R: unzipped, N: maxInfraBytes + 1}
	reader := tar.NewReader(limited)
	files := 0
	for entries := 0; ; entries++ {
		header, err := reader.Next()
		if limited.N <= 0 || entries > maxInfraEntries {
			return errInfraTooLarge
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrBadInfra, err)
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		rel, top, err := entryPath(header.Name)
		if err != nil {
			return err
		}
		if top != InfraDir {
			return fmt.Errorf("%w: %q is outside the top directory %s", ErrUnsafeEntry, header.Name, InfraDir)
		}
		if err := writeEntry(root, rel, header, reader); err != nil {
			if limited.N <= 0 {
				return errInfraTooLarge
			}
			return err
		}
		if header.Typeflag == tar.TypeReg {
			files++
		}
	}
	if files == 0 {
		return fmt.Errorf("%w: it has no files", ErrBadInfra)
	}
	return nil
}

// hasFiles reports whether dir has every file of want with the same content. Other files in dir, for example
// terraform.tfvars and the Terraform state, do not count.
func hasFiles(dir, want string) (bool, error) {
	same := true
	err := filepath.WalkDir(want, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(want, path)
		if err != nil {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		target := filepath.Join(dir, rel)
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(content)) {
			same = false
			return fs.SkipAll
		}
		existing, err := os.ReadFile(target)
		if err != nil {
			return fmt.Errorf("compare %s with the release: %w", target, err)
		}
		if !bytes.Equal(existing, content) {
			same = false
			return fs.SkipAll
		}
		return nil
	})
	return same, err
}
