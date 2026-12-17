package operator

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRefuseRemovedValues(t *testing.T) {
	installed := `{"domain":"a.example","webhooks":"direct","identity":{"adminGroup":"admins"},"advanced":{"storageClassName":"gp3","jobs":{"nodeSelector":{"nullify.io/pool":"jobs"}}},
"postgresql":{"external":{"bootstrap":{"masterSecret":"nullify-postgres-bootstrap"}}}}`
	defaults := map[string]any{"domain": "", "webhooks": "direct", "identity": map[string]any{"adminGroup": ""}, "advanced": map[string]any{"storageClassName": ""}}

	for _, tt := range []struct {
		name    string
		config  map[string]any
		want    string
		wantErr error
	}{
		{name: "one setting only", config: map[string]any{"advanced": map[string]any{"storageClassName": "gp2"}}, want: `has: advanced.jobs.nodeSelector.nullify\.io/pool, domain, identity.adminGroup. With -f`, wantErr: ErrInvalidOption},
		{name: "every setting with new values", config: map[string]any{"domain": "b.example", "identity": map[string]any{"adminGroup": ""}, "advanced": map[string]any{"storageClassName": "gp3", "jobs": map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "jobs"}}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm * get values *", out: installed}})
			merged := map[string]any{}
			mergeValues(merged, defaults)
			mergeValues(merged, tt.config)

			err := refuseRemovedValues(t.Context(), testKube(), &chartValues{config: tt.config, merged: merged})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.want)
			require.NotContains(t, fmt.Sprint(err), "a.example")
		})
	}
}
