package childenv

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFilter(t *testing.T) {
	tests := []struct {
		name    string
		goos    string
		extra   []string
		environ []string
		want    []string
	}{
		{name: "windows names in any case", goos: "windows", extra: []string{"OPENAI_API_KEY"},
			environ: []string{`Path=C:\nodejs`, `SystemRoot=C:\Windows`, "ComSpec=cmd.exe", "PATHEXT=.EXE;.CMD", `LocalAppData=C:\Local`, `ProgramFiles(x86)=C:\x86`, "OpenAI_Api_Key=key"},
			want:    []string{`PATH=C:\nodejs`, `SYSTEMROOT=C:\Windows`, "COMSPEC=cmd.exe", "PATHEXT=.EXE;.CMD", `LOCALAPPDATA=C:\Local`, `PROGRAMFILES(X86)=C:\x86`, "OPENAI_API_KEY=key"}},
		{name: "windows credentials stay out", goos: "windows", environ: []string{"Nullify_Token=x", "AWS_SECRET_ACCESS_KEY=x", "=C:=C:\\"}, want: []string{}},
		{name: "unix names are case sensitive", goos: "linux", extra: []string{"no_proxy"},
			environ: []string{"PATH=/bin", "Path=/other", "no_proxy=localhost", "NO_PROXY=x", "APPDATA=x", "GITHUB_TOKEN=x"}, want: []string{"PATH=/bin", "no_proxy=localhost"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, New(tt.goos, tt.extra...).Filter(tt.environ))
		})
	}
}
