package operator

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReportProgressInTextOutput(t *testing.T) {
	var out, progress bytes.Buffer
	r := &report{out: &out, table: true, progress: progressTo(&out, &progress)}

	r.pass("helm", "v3.16.0")
	r.fail("storage", "no class")

	require.Equal(t, "  checked helm\n  checked storage\n", progress.String())
	require.Empty(t, out.String(), "the table prints at flush")
	r.flush()
	require.Contains(t, out.String(), "FAIL         storage\n             no class\n")
}

func TestReportProgressNotInJSONOutput(t *testing.T) {
	var stdout, progress bytes.Buffer
	sink := &jsonSink{stdout: &stdout}
	r := &report{out: sink, table: true, progress: progressTo(sink, &progress)}

	r.pass("helm", "v3.16.0")
	r.flush()

	require.Nil(t, r.progress)
	require.Empty(t, progress.String())
	require.Len(t, sink.checks, 1)
}
