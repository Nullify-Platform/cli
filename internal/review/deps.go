package review

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/nullify-platform/cli/internal/scan/manifest"
)

// maxDependencyChanges is the most dependency changes that a review keeps.
const maxDependencyChanges = 50

type dependencyKey struct {
	ecosystem manifest.Ecosystem
	name      string
}

// dependencyChanges compares each changed lockfile at the merge base with the head side of the change.
func (s *Scope) dependencyChanges(ctx context.Context) ([]DependencyChange, error) {
	parsers := manifest.DefaultParsers()
	var baseFiles, headFiles []manifest.File
	for i := range s.Files {
		f := &s.Files[i]
		if f.Withheld != WithheldLockfile {
			continue
		}

		from := f.Path
		if f.From != "" {
			from = f.From
		}
		base, err := s.readBlob(ctx, s.MergeBase+":"+from)
		switch {
		case errors.Is(err, errFileTooLarge):
			f.Withheld = WithheldTooLarge
			continue
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read %s at the merge base: %w", from, err)
		}

		head, err := s.readHead(ctx, f.Path)
		switch {
		case errors.Is(err, errFileTooLarge):
			f.Withheld = WithheldTooLarge
			continue
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read %s: %w", f.Path, err)
		}
		baseFiles = append(baseFiles, manifest.File{Path: f.Path, Data: base})
		headFiles = append(headFiles, manifest.File{Path: f.Path, Data: head})
	}
	if len(headFiles) == 0 {
		return nil, nil
	}

	base := entriesByKey(manifest.ParseAll(parsers, baseFiles).Entries)
	head := entriesByKey(manifest.ParseAll(parsers, headFiles).Entries)

	var out []DependencyChange
	for k, h := range head {
		b, inBase := base[k]
		switch {
		case !inBase:
			out = append(out, DependencyChange{Ecosystem: string(k.ecosystem), Name: k.name, Version: h.Version, Kind: "added", File: h.File})
		case b.Version != h.Version:
			out = append(out, DependencyChange{Ecosystem: string(k.ecosystem), Name: k.name, Version: h.Version,
				PreviousVersion: b.Version, Kind: "bumped", File: h.File})
		}
	}
	for k, b := range base {
		if _, inHead := head[k]; !inHead {
			out = append(out, DependencyChange{Ecosystem: string(k.ecosystem), Name: k.name, PreviousVersion: b.Version, Kind: "removed", File: b.File})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func entriesByKey(entries []manifest.Entry) map[dependencyKey]manifest.Entry {
	out := map[dependencyKey]manifest.Entry{}
	for _, e := range entries {
		out[dependencyKey{ecosystem: e.Ecosystem, name: e.Name}] = e
	}
	return out
}
