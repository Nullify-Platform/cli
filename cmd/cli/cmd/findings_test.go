package cmd

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestFindingsTables(t *testing.T) {
	signed := "https://b.s3.ap-southeast-2.amazonaws.com/f.json?X-Amz-Credential=ASIA%2F1&X-Amz-Security-Token=secret-token&X-Amz-Signature=abc"
	tests := []struct {
		name  string
		data  string
		table output.Table
		want  string
	}{
		{
			name: "one row a finding",
			data: `{"findings":[{"id":"01M8WXGS82B2EJ1585M6DY9Y76","effectivePriority":"IMPORTANT","severity":"HIGH","type":"Code",` +
				`"title":"Hardcoded key","aiTitle":"Hardcoded session key","repository":"go-webapp-sample","filePath":"session/session.go","startLine":43},` +
				`{"id":"01M8WXGS82B2EJ1585MDVEEHME","priorityLabel":"NEGLIGIBLE","vulnerabilitiesMaxSeverity":"LOW","type":"Dependencies",` +
				`"title":"lodash prototype pollution","repository":"orders-api","packageFilePath":"package-lock.json"}],"total":9,"returned":2,"truncated":true}`,
			table: findingsTable,
			want: "ID                          PRIORITY    SEVERITY  TYPE          TITLE                       REPOSITORY        LOCATION\n" +
				"01M8WXGS82B2EJ1585M6DY9Y76  IMPORTANT   HIGH      Code          Hardcoded session key       go-webapp-sample  session/session.go:43\n" +
				"01M8WXGS82B2EJ1585MDVEEHME  NEGLIGIBLE  LOW       Dependencies  lodash prototype pollution  orders-api        package-lock.json\n" +
				"2 of 9 findings\n",
		},
		{
			name: "a finding record leaves out the signed url",
			data: `{"finding":{"id":"01M8WXGS82B2EJ1585M6DY9Y76","title":"Hardcoded key","severity":"HIGH","type":"Code","branch":"master",` +
				`"description":"see ` + signed + `"},"presignedUrl":"` + signed + `","version":"v"}`,
			table: findingRecord,
			want: "ID        01M8WXGS82B2EJ1585M6DY9Y76\n" +
				"Title     Hardcoded key\n" +
				"Severity  HIGH\n" +
				"Type      Code\n" +
				"Branch    master\n" +
				"Summary   see https://b.s3.ap-southeast-2.amazonaws.com/f.json?[signed query removed]\n",
		},
		{
			name:  "a finding record shows the triaged severity label, as the findings list does",
			data:  `{"finding":{"id":"01M8WXGS82B2EJ1585M6DY9Y76","title":"Hardcoded key","severity":"MEDIUM","severityLabel":"HIGH","type":"Code"}}`,
			table: findingRecord,
			want: "ID        01M8WXGS82B2EJ1585M6DY9Y76\n" +
				"Title     Hardcoded key\n" +
				"Severity  HIGH\n" +
				"Type      Code\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cmd := &cobra.Command{Use: "test"}
			cmd.Flags().StringP("output", "o", "json", "")
			require.NoError(t, cmd.Flags().Set("output", "table"))
			cmd.SetOut(&buf)

			err := output.PrintTable(cmd, []byte(tt.data), tt.table)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, buf.String())
		})
	}
}

func TestNoteUnmonitoredRepository(t *testing.T) {
	tests := []struct {
		name     string
		repo     string
		answer   string
		wantNote string
	}{
		{name: "a monitored repository gets no note", repo: "acme/go-webapp-sample", answer: `{"repositories":[{"owner":"acme","repository":"go-webapp-sample","repositoryId":"1","isEnrolled":true}],"nextToken":""}`},
		{name: "an unknown repository is named", repo: "acme/cli", answer: `{"repositories":[],"nextToken":""}`, wantNote: "acme/cli (from the git remote) is not a monitored repository in this organization"},
		{name: "a repository that is not enrolled is named", repo: "acme/cli", answer: `{"repositories":[{"owner":"acme","repository":"cli","repositoryId":"2","isEnrolled":false}],"nextToken":""}`, wantNote: "acme/cli (from the git remote) is not a monitored repository"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testAPIClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, tt.answer) })
			cmd := &cobra.Command{Use: "test"}
			cmd.Flags().Bool("quiet", false, "")
			cmd.SetContext(context.Background())

			var err error
			stderr := captureStderr(t, func() { err = noteUnmonitoredRepository(cmd, c, tt.repo) })

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantNote == "", stderr == "")
			require.Contains(t, stderr, tt.wantNote)
		})
	}
}

func TestParseFindingsTypesAndPriorityFlag(t *testing.T) {
	types, err := parseFindingsTypes("sast,sca,sast")
	require.NoError(t, err)
	require.Equal(t, []string{"Code", "Dependencies", "Containers"}, types)

	_, err = parseFindingsTypes("sast,bogus")
	require.Error(t, err)

	require.NotNil(t, findingsCmd.Flags().Lookup("priority"))
	require.NotNil(t, findingsListCmd.Flags().Lookup("priority"))
	require.NotNil(t, findingsCmd.Flags().Lookup("include-pr-branches"))
	require.NotNil(t, findingsListCmd.Flags().Lookup("include-pr-branches"))
}
