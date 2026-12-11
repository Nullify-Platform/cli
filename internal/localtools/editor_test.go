package localtools

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/checkpoint"
)

func TestEditorReviewedChange(t *testing.T) {
	edited := "package main\n\nfunc main() { runSafely() }\n"
	proposed := "package main\n\nfunc main() { run() }\n"
	original := mainGo
	tests := []struct {
		name       string
		files      map[string]string
		input      string
		answer     Answer
		touch      bool
		wantChange *Change
		wantFile   string
		wantOutput string
		wantLabels []string
		wantKnown  bool // the model may change the file again without a read
	}{
		{name: "the proposed edit accepted unchanged is written", files: map[string]string{"main.go": mainGo}, input: readEdit,
			answer:     Answer{Allow: true, Content: &proposed},
			wantChange: &Change{Path: "main.go", Original: &original, Proposed: proposed},
			wantFile:   proposed, wantOutput: "Wrote main.go as accepted in the editor (3 lines).",
			wantLabels: []string{"main.go: Wrote main.go as accepted in the editor (3 lines)"}, wantKnown: true},
		{name: "content changed in the editor is written and the model must read it again", files: map[string]string{"main.go": mainGo}, input: readEdit,
			answer:     Answer{Allow: true, Content: &edited},
			wantChange: &Change{Path: "main.go", Original: &original, Proposed: proposed},
			wantFile:   edited,
			wantOutput: "Wrote main.go as accepted in the editor (3 lines). The user changed the proposed content in the editor before accepting it. Read the file before you change it again.",
			wantLabels: []string{"main.go: Wrote main.go as accepted in the editor (3 lines)"}},
		{name: "a new file accepted in the editor is created", input: `{"file_path":"new.go","content":"package main\n"}`,
			answer:     Answer{Allow: true, Content: &edited},
			wantChange: &Change{Path: "new.go", Proposed: "package main\n"},
			wantFile:   edited,
			wantOutput: "Wrote new.go as accepted in the editor (3 lines). The user changed the proposed content in the editor before accepting it. Read the file before you change it again.",
			wantLabels: []string{"new.go: Wrote new.go as accepted in the editor (3 lines)"}},
		{name: "a file changed on disk while the editor was open is not written", files: map[string]string{"main.go": mainGo}, input: readEdit,
			answer: Answer{Allow: true, Content: &edited}, touch: true,
			wantChange: &Change{Path: "main.go", Original: &original, Proposed: proposed},
			wantFile:   "package other\n",
			wantOutput: "local: the file changed after it was read; read it again (it changed while waiting for approval)", wantKnown: true},
		{name: "a change rejected in the editor is declined", files: map[string]string{"main.go": mainGo}, input: readEdit,
			answer:     Answer{Feedback: "The user rejected the change in the editor."},
			wantChange: &Change{Path: "main.go", Original: &original, Proposed: proposed},
			wantFile:   mainGo, wantOutput: "The user declined this action.\nUser's instructions: The user rejected the change in the editor.", wantKnown: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{files: tt.files})
			store, err := checkpoint.Open(env.home, "s1")
			require.NoError(t, err)
			x.SetGuards(Guards{Checkpoints: store})
			x.Handle(context.Background(), Call{ID: "r", Name: "read", Input: json.RawMessage(`{"file_path":"main.go"}`)}, nil, nil)
			path := env.path(map[bool]string{true: "new.go", false: "main.go"}[tt.files == nil])
			asker := &scriptedAsker{answer: tt.answer, onAsk: func() {
				map[bool]func(){true: func() { _ = os.WriteFile(path, []byte("package other\n"), 0o644) }, false: func() {}}[tt.touch]()
			}}

			got := x.Handle(context.Background(), Call{ID: "c", Name: map[bool]string{true: "write", false: "edit"}[tt.files == nil], Input: json.RawMessage(tt.input)}, asker, nil)

			want := *tt.wantChange
			want.Path = env.path(want.Path)
			require.Equal(t, &want, asker.prompts[0].Change)
			require.Equal(t, tt.wantOutput, got.Output)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, tt.wantFile, string(data))
			var labels []string
			for _, c := range store.List() {
				labels = append(labels, c.Label)
			}
			require.Equal(t, tt.wantLabels, labels)
			_, known := x.impl.ledger[path]
			require.Equal(t, tt.wantKnown, known)
		})
	}
}
