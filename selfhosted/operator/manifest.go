package operator

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// decodeManifest decodes each document of a rendered manifest. With an error
// it returns the documents before the one that does not decode.
func decodeManifest[T any](manifest string) ([]T, error) {
	var documents []T
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var document T
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return documents, nil
		}
		if err != nil {
			return documents, fmt.Errorf("decode rendered manifest: %w", err)
		}
		documents = append(documents, document)
	}
}
