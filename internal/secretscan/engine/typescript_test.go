package engine_test

import (
	"encoding/base64"
	"testing"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
	"github.com/nullify-platform/cli/internal/secretscan/engine/rules"
)

func TestTypeScriptAssignmentContext(t *testing.T) {
	scanner, err := engine.Compile(rules.Credentials())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, source string
		want               bool
	}{
		{"member", "client.ts", "const headers = {\n  'X-Api-Key': params.gateway.token,\n}", false},
		{"quoted", "client.ts", "  'X-Api-Key': 'params.gateway.token',", true},
		{"plain", "app.env", "API_KEY=params.gateway.token", true},
		{"enum", "types.ts", "export enum Event {\n public_workload_with_plaintext_secret = \"public_workload_with_plaintext_secret\",\n}", false},
		{"different", "types.ts", "export enum Event {\n public_workload_with_plaintext_secret = \"different_workload_with_plaintext_secret\",\n}", true},
		{"outside", "types.ts", " public_workload_with_plaintext_secret = \"public_workload_with_plaintext_secret\",", true},
		{"type", "agent.ts", "interface Session {\n  readonly token: AIGatewayTokenResponse;\n}", false},
		{"pick", "agent.ts", "function send(\n  token: Pick<AIGatewayTokenResponse, 'allowedModels' | 'defaultModel'>,\n) {}", false},
		{"quoted type", "agent.ts", "  token: 'AIGatewayTokenResponse';", true},
		{"encoded reference", "agent.ts", base64.StdEncoding.EncodeToString([]byte("  'X-Api-Key': params.gateway.token,")), true},
		{"quoted member JSON", "agent.json", "{\"X-Api-Key\": \"params.gateway.token\"}", true},
		{"non TypeScript", "config.yaml", "  'X-Api-Key': params.gateway.token,", true},
		{"line endings", "agent.tsx", "interface Session {\n  readonly token: AIGatewayTokenResponse;\r\n}", false},
		{"enum followed by assignment", "event.ts", "enum Event {\n OTHER = 'OTHER',\n}\n public_workload_with_plaintext_secret = 'public_workload_with_plaintext_secret',", true},
		{"opaque field", "agent.ts", "interface Session {\n readonly token: ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF;\n}", true},
		{"opaque member", "agent.ts", "const headers = {\n 'X-Api-Key': abcdefghijk.lmnopqrstuvwxyz.token,\n}", true},
		{"standalone", "agent.ts", "  readonly token: AIGatewayTokenResponse;", true},
		{"template", "agent.ts", "const text = `\ninterface Session {\n  readonly token: AIGatewayTokenResponse;\n}\n`", true},
		{"comment", "agent.ts", "/*\ninterface Session {\n  readonly token: AIGatewayTokenResponse;\n}\n*/", true},
		{"JSX text", "agent.tsx", "<pre>\ninterface Session {\n  readonly token: AIGatewayTokenResponse;\n}</pre>", true},
		{"mixed", "agent.ts", "interface Session {\n  readonly token: AIGatewayTokenResponse;\n  token: 'AIGatewayTokenResponse';", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits, err := scanner.ScanContext(t.Context(), tc.path, []byte(tc.source))
			if err != nil {
				t.Fatal(err)
			}
			count, references := 0, 0
			for _, h := range hits {
				if h.RuleID == "generic-credential-assignment" {
					if h.TypeScriptReference {
						references++
					} else {
						count++
					}
				}
			}
			if (count == 1) != tc.want || count > 1 || (!tc.want && references != 1) {
				t.Fatalf("assignment count %d, want finding %v", count, tc.want)
			}
		})
	}
}
