package operator

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDiagnoseReportsTheReadsThatFailed(t *testing.T) {
	for _, tt := range []struct {
		name      string
		responses []response
		want      Diagnosis
		wantText  string
	}{
		{
			name:      "every read works",
			responses: []response{{match: "kubectl*", out: `{"items":[]}`}},
			want:      Diagnosis{Pods: []PodProblem{}, Events: []Event{}},
			wantText:  "Every pod of the release is ready.",
		},
		{
			name: "the pods cannot be read",
			responses: []response{
				{match: "kubectl*get pods*", exit: 1, stderr: "forbidden"},
				{match: "kubectl*", out: `{"items":[]}`},
			},
			want:     Diagnosis{Pods: []PodProblem{}, Events: []Event{}, Errors: []string{"read the pods: "}},
			wantText: "Not complete: read the pods: ",
		},
		{
			name: "the events of the Job namespace cannot be read",
			responses: []response{
				{match: "kubectl --namespace nullify-jobs get events*", exit: 1, stderr: "forbidden"},
				{match: "kubectl --namespace nullify get events*", out: `{"items":[{"metadata":{"namespace":"nullify"},"type":"Warning","reason":"BackOff","involvedObject":{"kind":"Pod","name":"api-1"}}]}`},
				{match: "kubectl*", out: `{"items":[]}`},
			},
			want: Diagnosis{Pods: []PodProblem{}, Events: []Event{{Namespace: "nullify", Type: "Warning", Reason: "BackOff", Object: "Pod/api-1"}},
				Errors: []string{"read the events: namespace nullify-jobs: "}},
			wantText: "Not complete: read the events: namespace nullify-jobs: ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			got := diagnose(t.Context(), k, time.Now().Add(-time.Hour), 0)
			for i, failure := range got.Errors {
				require.Contains(t, failure, "forbidden")
				got.Errors[i] = failure[:len(tt.want.Errors[i])]
			}
			require.Equal(t, tt.want, got)

			var text bytes.Buffer
			require.NoError(t, printDiagnosis(&text, got))
			require.Contains(t, text.String(), tt.wantText)
		})
	}
}
