package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFailedStepIsTheStepThatFailedLast(t *testing.T) {
	tests := []struct {
		name  string
		steps []journalStep
		want  string
	}{
		{name: "no step failed",
			steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepUpgrade, State: stepDone}}},
		{name: "one step failed",
			steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepUpgrade, State: stepFailed}},
			want:  stepUpgrade},
		{name: "a resumed upgrade whose check failed after migrate up --resume failed",
			steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepMigrate, State: stepFailed}, {Name: stepUpgrade, State: stepDone}, {Name: stepCheck, State: stepFailed}},
			want:  stepCheck},
		{name: "migrate up --resume that failed after the failed helm upgrade",
			steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepUpgrade, State: stepFailed}, {Name: stepMigrate, State: stepFailed}},
			want:  stepMigrate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := &journal{Operation: operationUpgrade, State: journalFailed, Steps: tt.steps}

			require.Equal(t, tt.want, j.failedStep())
		})
	}
}
