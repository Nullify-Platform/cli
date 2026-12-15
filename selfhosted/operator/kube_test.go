package operator

import (
	"errors"
	"testing"
)

func TestUnreachableNamesTheCause(t *testing.T) {
	for _, tc := range []struct {
		stderr string
		want   error
	}{
		{stderr: `Error in configuration: context was not found for specified context: kind-prd`, want: ErrContextNotFound},
		{stderr: `Error: Kubernetes cluster unreachable: context "gone" does not exist`, want: ErrContextNotFound},
		{stderr: `Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout`, want: ErrClusterUnreachable},
		{stderr: `Get "https://10.0.0.1:6443/api": context deadline exceeded`, want: ErrClusterUnreachable},
		{stderr: `Error from server (NotFound): namespaces "nullify" not found`, want: nil},
	} {
		err := unreachable(errors.New(tc.stderr))
		for _, sentinel := range []error{ErrContextNotFound, ErrClusterUnreachable} {
			if got := errors.Is(err, sentinel); got != (sentinel == tc.want) {
				t.Errorf("%q: errors.Is(%v) = %v", tc.stderr, sentinel, got)
			}
		}
	}
}
