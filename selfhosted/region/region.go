// Package region maps the region of a self-hosted licence to the public
// Nullify endpoints that the install and the CLI use: the billing API, the AI
// gateway and the release distribution service.
package region

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Region is the Nullify region that serves a self-hosted install.
type Region string

// The regions of the Nullify cloud services for self-hosted installs.
const (
	AU Region = "au"
	EU Region = "eu"
	US Region = "us"
)

// LegacyOrigin is the billing origin of licences that were issued before the
// region claim. The AU region serves it.
const LegacyOrigin = "https://billing.nullify.ai"

// Endpoints are the public Nullify endpoints of an install.
type Endpoints struct {
	// Region is empty for a test stack whose origin is not a Nullify region.
	Region Region `json:"region,omitempty"`
	// BillingURL is the origin of the billing API.
	BillingURL string `json:"billingURL"`
	// GatewayURL is the origin of the AI gateway. The billing API serves it.
	GatewayURL string `json:"gatewayURL"`
	// DistributionURL is the origin of the release distribution service.
	DistributionURL string `json:"distributionURL,omitempty"`
}

var regions = map[Region]Endpoints{
	AU: {Region: AU, BillingURL: "https://billing.au.nullify.ai", GatewayURL: "https://billing.au.nullify.ai", DistributionURL: "https://distribution.au.nullify.ai"},
	EU: {Region: EU, BillingURL: "https://billing.eu.nullify.ai", GatewayURL: "https://billing.eu.nullify.ai", DistributionURL: "https://distribution.eu.nullify.ai"},
	US: {Region: US, BillingURL: "https://billing.us.nullify.ai", GatewayURL: "https://billing.us.nullify.ai", DistributionURL: "https://distribution.us.nullify.ai"},
}

// Errors of the region table.
var (
	// ErrUnknownRegion is returned for a region that is not au, eu or us.
	ErrUnknownRegion = errors.New("unknown region: use au, eu or us")
	// ErrNoRegion is returned for a licence that names no region and no cloud_url.
	ErrNoRegion = errors.New("the licence names no region")
	// ErrRegionConflict is returned when a URL is the origin of another region.
	ErrRegionConflict = errors.New("the URL is the origin of another region")
	// ErrInvalidOrigin is returned for a URL that is not an https URL with a host.
	ErrInvalidOrigin = errors.New("not an https URL")
)

// Regions returns the regions in a fixed order.
func Regions() []Region {
	return []Region{AU, EU, US}
}

// Parse returns the region that s names (au, eu or us, in any case).
func Parse(s string) (Region, error) {
	r := Region(strings.ToLower(strings.TrimSpace(s)))
	if _, ok := regions[r]; !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownRegion, s)
	}
	return r, nil
}

// Lookup returns the endpoints of r.
func Lookup(r Region) (Endpoints, bool) {
	e, ok := regions[r]
	return e, ok
}

// Resolve returns the endpoints of a licence from its region and cloud_url
// claims. A region gives the endpoints of the region. A cloud_url of a Nullify
// region gives that region. Another cloud_url is a test stack: its billing and
// gateway origin is the cloud_url and it has no distribution URL unless a
// region is named. Both claims must agree.
func Resolve(licenceRegion, cloudURL string) (Endpoints, error) {
	var named Region
	if strings.TrimSpace(licenceRegion) != "" {
		r, err := Parse(licenceRegion)
		if err != nil {
			return Endpoints{}, err
		}
		named = r
	}
	if strings.TrimSpace(cloudURL) == "" {
		if named == "" {
			return Endpoints{}, ErrNoRegion
		}
		return regions[named], nil
	}

	origin, err := Canonical(cloudURL)
	if err != nil {
		return Endpoints{}, err
	}
	owner, nullifyOrigin := regionOf(origin)
	if nullifyOrigin && named != "" && owner != named {
		return Endpoints{}, fmt.Errorf("%w: %s is the %s origin, the licence region is %s", ErrRegionConflict, cloudURL, owner, named)
	}
	if nullifyOrigin {
		e := regions[owner]
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(cloudURL), "/"), LegacyOrigin) {
			e.BillingURL, e.GatewayURL = LegacyOrigin, LegacyOrigin
		}
		return e, nil
	}

	e := Endpoints{BillingURL: origin, GatewayURL: origin}
	if named != "" {
		e.Region = named
		e.DistributionURL = regions[named].DistributionURL
	}
	return e, nil
}

// Canonical returns the origin of raw: scheme and host in lower case, without
// a path. The legacy billing origin maps to the AU origin.
func Canonical(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidOrigin, raw)
	}
	origin := "https://" + strings.ToLower(u.Host)
	if origin == LegacyOrigin {
		return regions[AU].BillingURL, nil
	}
	return origin, nil
}

// SameOrigin reports whether a and b are the same origin, with the legacy
// billing origin equal to the AU origin.
func SameOrigin(a, b string) bool {
	ca, errA := Canonical(a)
	cb, errB := Canonical(b)
	return errA == nil && errB == nil && ca == cb
}

func regionOf(origin string) (Region, bool) {
	for _, r := range Regions() {
		if regions[r].BillingURL == origin {
			return r, true
		}
	}
	return "", false
}
