package operator

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWizardRetryHintNamesFileAndFlags(t *testing.T) {
	hint := wizardRetryHint("my-values.yaml")

	for _, want := range []string{"my-values.yaml", "--force", "install -f my-values.yaml"} {
		assert.Contains(t, hint, want)
	}
}
