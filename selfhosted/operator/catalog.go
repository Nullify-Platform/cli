package operator

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
)

// Catalog lists the models that an install can use with its own provider
// keys, and the public endpoint of each provider type that has a fixed one.
type Catalog struct {
	BYOKModelIDs     []string          `json:"byokModelIds"`
	ProviderBaseURLs map[string]string `json:"providerBaseURLs"`
}

//go:embed catalog.json
var defaultCatalog []byte

// DefaultCatalog returns the catalog of the current chart release.
func DefaultCatalog() *Catalog {
	catalog, err := ParseCatalog(defaultCatalog)
	if err != nil {
		panic(err)
	}
	return catalog
}

// ParseCatalog reads a catalog document, for example files/catalog.json of a
// chart.
func ParseCatalog(raw []byte) (*Catalog, error) {
	var catalog Catalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil, fmt.Errorf("read the model catalog: %w", err)
	}
	if len(catalog.BYOKModelIDs) == 0 {
		return nil, fmt.Errorf("%w: the model catalog lists no model", ErrInvalidOption)
	}
	slices.Sort(catalog.BYOKModelIDs)
	return &catalog, nil
}
