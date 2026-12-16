package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestIntegrationPackageDockerBuild(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}

	plan, err := packageDockerPlan("npm", dockerCredential{host: "pkg.invalid", id: "fixture", token: "offline-test"})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"child/package.json": `{"name":"child","version":"1.0.0"}`,
		"package.json":       `{"name":"offline","version":"1.0.0","dependencies":{"child":"file:child"}}`,
		"package-lock.json": `{
			"name":"offline","version":"1.0.0","lockfileVersion":3,"requires":true,
			"packages":{
				"":{"name":"offline","version":"1.0.0","dependencies":{"child":"file:child"}},
				"child":{"version":"1.0.0"},
				"node_modules/child":{"resolved":"child","link":true}
			}
		}`,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}

	body := `FROM docker.io/library/node:22.24.0-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
WORKDIR /app
COPY . .
ENV NPM_CONFIG_OFFLINE=true
` + plan.fragment() + `
RUN test -f node_modules/child/package.json && test ! -e /run/secrets/nullify.npmrc && test ! -e /app/.npmrc
`
	tag := fmt.Sprintf("nullify-test-offline:%d", time.Now().UnixNano())
	if err := plan.execute(t.Context(), dockerBuilder{path: docker}, dir, tag, []byte(body), "42"); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(docker, "image", "rm", tag).Run(); err != nil {
		t.Fatalf("remove test image %s: %v", tag, err)
	}
}
