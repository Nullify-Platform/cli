package region_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/region"
)

func TestParse(t *testing.T) {
	for _, tt := range []struct {
		in      string
		want    region.Region
		wantErr error
	}{
		{in: "au", want: region.AU},
		{in: " EU ", want: region.EU},
		{in: "us", want: region.US},
		{in: "", wantErr: region.ErrUnknownRegion},
		{in: "eu-central-1", wantErr: region.ErrUnknownRegion},
	} {
		got, err := region.Parse(tt.in)
		require.ErrorIs(t, err, tt.wantErr, tt.in)
		require.Equal(t, tt.want, got, tt.in)
	}
}

func TestResolve(t *testing.T) {
	au, _ := region.Lookup(region.AU)
	eu, _ := region.Lookup(region.EU)
	us, _ := region.Lookup(region.US)
	legacy := au
	legacy.BillingURL, legacy.GatewayURL = region.LegacyOrigin, region.LegacyOrigin

	for _, tt := range []struct {
		name     string
		region   string
		cloudURL string
		want     region.Endpoints
		wantErr  error
	}{
		{name: "au", region: "au", want: au},
		{name: "eu", region: "eu", want: eu},
		{name: "us", region: "us", want: us},
		{name: "neither", wantErr: region.ErrNoRegion},
		{name: "unknown", region: "ap", wantErr: region.ErrUnknownRegion},
		{name: "cloud_url of a region", cloudURL: "https://billing.eu.nullify.ai/", want: eu},
		{name: "cloud_url and region agree", region: "us", cloudURL: "https://BILLING.us.nullify.ai", want: us},
		{name: "cloud_url of another region", region: "eu", cloudURL: "https://billing.us.nullify.ai", wantErr: region.ErrRegionConflict},
		{name: "legacy origin", cloudURL: "https://billing.nullify.ai", want: legacy},
		{name: "legacy origin with eu", region: "eu", cloudURL: "https://billing.nullify.ai", wantErr: region.ErrRegionConflict},
		{name: "test stack", cloudURL: "https://billing.test.example", want: region.Endpoints{BillingURL: "https://billing.test.example", GatewayURL: "https://billing.test.example"}},
		{name: "test stack in us", region: "us", cloudURL: "https://billing.test.example", want: region.Endpoints{Region: region.US, BillingURL: "https://billing.test.example", GatewayURL: "https://billing.test.example", DistributionURL: us.DistributionURL}},
		{name: "plain http", region: "au", cloudURL: "http://billing.au.nullify.ai", wantErr: region.ErrInvalidOrigin},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := region.Resolve(tt.region, tt.cloudURL)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSameOrigin(t *testing.T) {
	require.True(t, region.SameOrigin("https://billing.nullify.ai", "https://billing.au.nullify.ai/"))
	require.False(t, region.SameOrigin("https://billing.au.nullify.ai", "https://billing.eu.nullify.ai"))
	require.False(t, region.SameOrigin("http://billing.nullify.ai", "http://billing.nullify.ai"))
}

func TestEveryRegionHasPublicHTTPSEndpoints(t *testing.T) {
	for _, r := range []region.Region{region.AU, region.EU, region.US} {
		e, ok := region.Lookup(r)
		require.True(t, ok)
		for _, u := range []string{e.BillingURL, e.GatewayURL, e.DistributionURL} {
			_, err := region.Canonical(u)
			require.NoError(t, err, u)
			require.Contains(t, u, "."+string(r)+".nullify.ai")
		}
	}
}
