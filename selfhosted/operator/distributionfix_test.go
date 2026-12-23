package operator

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
	"github.com/nullify-platform/cli/selfhosted/release"
)

func TestDistributionFixNamesTheActionOfEachRefusal(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{name: "bad credential", err: fmt.Errorf("%w: /v1/registry/token: the install credential of the licence bundle does not verify", release.ErrUnauthorized), want: "exactly as Nullify sent it"},
		{name: "grace ended", err: fmt.Errorf("%w: /v1/registry/token: the licence is not valid yet or its grace period ended", release.ErrForbidden), want: "license show"},
		{name: "quota", err: fmt.Errorf("%w: /v1/registry/token: the daily request limit of the licence is reached", release.ErrQuotaExceeded), want: "00:00 UTC"},
		{name: "token service refusal", err: fmt.Errorf("%w: 403 the licence has no access to releases", registrycred.ErrRefused), want: "refused the licence"},
		{name: "no route", err: fmt.Errorf("call /v1/registry/token: %w", &url.Error{Op: "Post", URL: "https://distribution.example", Err: errors.New("dial tcp: i/o timeout")}), want: "HTTPS egress"},
		{name: "no such host", err: fmt.Errorf("get a registry login: %w", &url.Error{Op: "Post", URL: "https://distribution.example", Err: &net.DNSError{Err: "no such host", Name: "distribution.example", IsNotFound: true}}), want: "the name distribution.example has no address: give the address of your distribution service with --dist-url https://<host>"},
		{name: "no licence", err: fmt.Errorf("%w: pass --license", ErrInvalidOption)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fix := distributionFix(tt.err)
			if tt.want == "" {
				require.Empty(t, fix)
				require.Equal(t, tt.err, withDistributionFix(tt.err))
				return
			}
			require.Contains(t, fix, tt.want)
			if tt.name != "no route" {
				require.NotContains(t, fix, "egress", "a refusal of the licence is not a network problem")
			}
			wrapped := withDistributionFix(tt.err)
			require.ErrorIs(t, wrapped, tt.err)
			require.Contains(t, wrapped.Error(), tt.want)
		})
	}
}
