package toolchain

import (
	"strings"
	"testing"
)

func TestPolicyResponse(t *testing.T) {
	raw := `{"revision":9,"managedTools":{"mode":"locked","dockerEnabled":false,"automaticInstall":false,"tools":[{"name":"node","versions":["22.x","20.0.1"],"defaultVersion":"22.1.0"}],"revokedDigests":["` + strings.Repeat("f", 64) + `"]}}`
	resp, err := parseResponse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	p := resp.ManagedTools
	sum := strings.Repeat("0", 64)
	if !p.Allows("node", "22.0.1", sum) || !p.Allows("node", "20.0.1", sum) || p.Allows("node", "20.0.2", sum) || p.Allows("node", "22.1.1", strings.Repeat("f", 64)) || p.Allows("npm", "22.1.1", sum) || p.Allows("node", "22.1.1", "") {
		t.Fatal("incorrect tool policy decision")
	}
	for _, bad := range []string{raw + "{}", `{"revision":1}`, strings.Replace(raw, "22.x", "* ", 1), strings.Replace(raw, "22.1.0", "21.0.0", 1), strings.Replace(raw, "locked", "unknown", 1), strings.Replace(raw, "9,", "0,", 1)} {
		if _, err := parseResponse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHelperEnvironment(t *testing.T) {
	got := helperEnvironment([]string{"HOME=/home/test", "Path=/extra", "USERPROFILE=profile", "SystemRoot=root", "NULLIFY_TOKEN=secret", "HTTPS_PROXY=proxy", "LD_PRELOAD=lib"})
	if strings.Join(got, " ") != "HOME=/home/test USERPROFILE=profile SystemRoot=root" {
		t.Fatal("unexpected helper environment")
	}
}
