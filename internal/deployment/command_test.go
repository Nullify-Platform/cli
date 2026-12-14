package deployment

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const installedFacts = `{
	"publicURL":{"api":"https://Tools.example.com:443/nullify/api/", "blob":"https://private.example.com"},
	"products":["code"], "billingMode":"offline", "aiMode":"direct",
	"postgresEnv":[{"name":"private configuration"}]
}`

const host = "tools.example.com/nullify/api"

type commands struct {
	facts  string
	fail   string
	calls  [][]string
	output bytes.Buffer
}

var errTool = errors.New("tool failed")

func (c *commands) run(ctx context.Context, stdout, stderr io.Writer, program string, args ...string) error {
	c.calls = append(c.calls, append([]string{program}, args...))
	if c.fail == args[0] {
		return errTool
	}
	if program == "kubectl" {
		_, err := io.WriteString(stdout, c.facts)
		return err
	}
	return nil
}

func (c *commands) invoke(api string, args ...string) error {
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true, Version: "1.0.0"}
	root.AddCommand(newCommand(func(context.Context) (string, error) { return api, nil }, c.run))
	root.SetArgs(append([]string{"k8s"}, args...))
	root.SetOut(&c.output)
	root.SetErr(io.Discard)
	return root.Execute()
}

func TestTarget(t *testing.T) {
	for _, tt := range []struct {
		name, api, facts string
		args             []string
		wantCalls        int
	}{
		{name: "cloud", api: "acme.nullify.ai", args: []string{"status", "--kube-context=prod"}},
		{name: "no context", api: host, args: []string{"status"}},
		{name: "empty namespace", api: host, args: []string{"status", "--kube-context=prod", "--namespace="}},
		{name: "bad release", api: host, args: []string{"status", "--kube-context=prod", "--release=--help"}},
		{name: "damaged ConfigMap", api: host, args: []string{"status", "--kube-context=prod"}, facts: "{", wantCalls: 1},
		{name: "absent API", api: host, args: []string{"health", "--kube-context=prod"}, facts: "{}", wantCalls: 1},
		{name: "different host", api: "other.example.com/nullify/api", args: []string{"update", "--apply", "--chart=.", "--backup-dir=backup", "--backup-recipient=cert", "--kube-context=prod"}, facts: installedFacts, wantCalls: 1},
		{name: "different path", api: "tools.example.com/api", args: []string{"doctor", "--in-cluster", "--kube-context=prod"}, facts: installedFacts, wantCalls: 1},
		{name: "different port", api: "tools.example.com:8443/nullify/api", args: []string{"test", "--kube-context=prod"}, facts: installedFacts, wantCalls: 1},
		{name: "insecure URL", api: host, args: []string{"health", "--kube-context=prod"}, facts: `{"publicURL":{"api":"http://tools.example.com/nullify/api"}}`, wantCalls: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := commands{facts: tt.facts}
			require.Error(t, c.invoke(tt.api, tt.args...))
			require.Len(t, c.calls, tt.wantCalls)
			require.Empty(t, c.output.String())
		})
	}
}

func TestInfo(t *testing.T) {
	c := commands{facts: installedFacts}
	require.NoError(t, c.invoke(host, "info", "--kube-context=prod", "--namespace=sec", "--release=app"))
	require.Equal(t, [][]string{{"kubectl", "get", "configmap", "app-operator", "--context=prod", "--namespace=sec", "--request-timeout=30s", `-o=jsonpath={.data.facts\.json}`}}, c.calls)
	require.JSONEq(t, `{"publicURL":{"api":"https://Tools.example.com:443/nullify/api/"},"products":["code"],"billingMode":"offline","aiMode":"direct"}`, c.output.String())
}

func TestCompanion(t *testing.T) {
	for _, tt := range []struct {
		name       string
		args, want []string
	}{
		{"doctor", []string{"doctor"}, []string{"doctor"}},
		{"probe", []string{"doctor", "--in-cluster"}, []string{"doctor", "--in-cluster"}},
		{"status", []string{"status"}, []string{"status"}},
		{"test", []string{"test"}, []string{"test", "--smoke"}},
		{"summary", []string{"support-bundle"}, []string{"support-bundle", "--summary-only"}},
		{"preview", []string{"update", "--chart", "oci://mirror.example:5000/charts/nullify", "--version", "1.2.3", "-f", "first file.yaml", "-f", "second.yaml"},
			[]string{"upgrade", "--chart=oci://mirror.example:5000/charts/nullify", "--version=1.2.3", "--values=first file.yaml", "--values=second.yaml", "--dry-run"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := commands{facts: installedFacts}
			require.NoError(t, c.invoke(host, append(tt.args, "--kube-context=prod", "--namespace=sec", "--release=app")...))
			require.Len(t, c.calls, 2)
			want := append([]string{"nullify-k8s"}, tt.want...)
			require.Equal(t, append(want, "--kube-context=prod", "--namespace=sec", "--release=app"), c.calls[1])
		})
	}
}

func TestApply(t *testing.T) {
	for _, tt := range []struct {
		name, fail string
		wantErr    error
		wantCalls  int
	}{
		{"no cluster access", "get", errTool, 1},
		{"upgrade failed", "upgrade", errTool, 2},
		{"health failed", "health", errTool, 3},
		{"smoke failed", "test", errTool, 4},
		{"healthy", "", nil, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			chart := t.TempDir()
			c := commands{facts: installedFacts, fail: tt.fail}
			err := c.invoke(host, "update", "--kube-context=prod", "--chart", chart, "--apply", "--backup-dir", "backup", "--backup-recipient", "cert.pem", "--backup-skip-databases")
			require.ErrorIs(t, err, tt.wantErr)
			want := [][]string{
				{"kubectl", "get", "configmap", "nullify-operator", "--context=prod", "--namespace=nullify", "--request-timeout=30s", `-o=jsonpath={.data.facts\.json}`},
				{"nullify-k8s", "upgrade", "--chart=" + chart, "--backup-dir=backup", "--backup-recipient=cert.pem", "--backup-skip-databases", "--kube-context=prod", "--namespace=nullify", "--release=nullify"},
				{"nullify-k8s", "health", "--kube-context=prod", "--namespace=nullify", "--release=nullify"},
				{"nullify-k8s", "test", "--smoke", "--kube-context=prod", "--namespace=nullify", "--release=nullify"},
			}
			require.Equal(t, want[:tt.wantCalls], c.calls)
		})
	}
}

func TestInvalidUpdate(t *testing.T) {
	for name, args := range map[string][]string{
		"no chart":          nil,
		"no backup":         {"--chart=.", "--apply"},
		"no certificate":    {"--chart=.", "--apply", "--backup-dir=dir"},
		"no version":        {"--chart=oci://mirror/charts/nullify"},
		"floating version":  {"--chart=oci://mirror/charts/nullify", "--version=>=1.2.3"},
		"local version":     {"--chart=.", "--version=1.2.3"},
		"chart credentials": {"--chart=oci://user:pass@mirror/charts/nullify", "--version=1.2.3"},
		"remote values":     {"--chart=.", "-f", "https://mirror/values.yaml"},
		"unexpected flag":   {"--chart=.", "--allow-downgrade"},
		"skip preflight":    {"--chart=.", "--skip-preflight"},
	} {
		t.Run(name, func(t *testing.T) {
			c := commands{facts: installedFacts}
			require.Error(t, c.invoke(host, append([]string{"update", "--kube-context=prod"}, args...)...))
			require.LessOrEqual(t, len(c.calls), 1)
		})
	}
}
