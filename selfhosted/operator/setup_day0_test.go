package operator

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testPrompter(input string) (*prompter, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return &prompter{reader: bufio.NewReader(strings.NewReader(input)), out: out}, out
}

func TestAskValidAsksAgainUntilTheAnswerIsValid(t *testing.T) {
	tests := []struct {
		name    string
		q       question
		input   string
		want    string
		problem string
	}{
		{name: "an empty answer to a required question",
			q: question{flag: "domain", prompt: "Base DNS name"}, input: "\nnullify.example.com\n",
			want: "nullify.example.com", problem: "an answer is needed"},
		{name: "a URL for the domain",
			q: question{flag: "domain", prompt: "Base DNS name"}, input: "https://nullify.example.com\nnullify.example.com\n",
			want: "nullify.example.com", problem: "is a URL"},
		{name: "an answer that is not a choice",
			q: question{flag: "tls-mode", prompt: "TLS", choices: tlsModes, fallback: "certManager"}, input: "letsencrypt\nsecret\n",
			want: "secret", problem: `"letsencrypt" is not one of certManager, secret, upstream`},
		{name: "a number with letters",
			q: question{flag: "github-app-id", prompt: "GitHub App id"}, input: "my-app\n12345\n",
			want: "12345", problem: "is not a number"},
		{name: "an email without an address",
			q: question{flag: "admin-email", prompt: "Email"}, input: "admin\nadmin@example.com\n",
			want: "admin@example.com", problem: "is not an email address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, out := testPrompter(tt.input)

			answer, err := p.askValid(tt.q)

			require.NoError(t, err)
			require.Equal(t, tt.want, answer)
			require.Contains(t, out.String(), tt.problem)
			require.Contains(t, out.String(), "Type the answer again")
		})
	}
}

func TestAskValidTakesAnEmptyAnswerWithADefault(t *testing.T) {
	p, out := testPrompter("\n")

	answer, err := p.askValid(question{flag: "profile", prompt: "Profile", choices: scaffoldProfiles, fallback: "minimal"})

	require.NoError(t, err)
	require.Empty(t, answer)
	require.NotContains(t, out.String(), "again")
}

func TestAskValidStopsWhenTheInputEnds(t *testing.T) {
	p, _ := testPrompter("\n")

	_, err := p.askValid(question{flag: "domain", prompt: "Base DNS name"})

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--domain")
}

func TestTLSQuestionOffersSecretWithoutCertManager(t *testing.T) {
	tlsDefault := func(a *answers) string {
		for _, q := range a.questions() {
			if q.flag == "tls-mode" {
				return q.fallback
			}
		}
		t.Fatal("no tls-mode question")
		return ""
	}

	require.Equal(t, "secret", tlsDefault(&answers{platform: "onprem", ingressClass: "nginx", certManagerChecked: true}))
	require.Equal(t, "certManager", tlsDefault(&answers{platform: "onprem", ingressClass: "nginx", certManagerChecked: true, certManager: true}))
	require.Equal(t, "certManager", tlsDefault(&answers{platform: "onprem", ingressClass: "nginx"}))
}

func TestCollectDoesNotAskTheSandboxDNSAddress(t *testing.T) {
	for _, q := range (&answers{}).questions() {
		if q.flag == "sandbox-dns-ip" {
			require.True(t, q.flagOnly, "only Firecracker sandboxes need it, and the wizard never sets advanced.sandbox.runtime firecracker")
			return
		}
	}
	t.Fatal("no sandbox-dns-ip question: its flag would be gone")
}

func TestStepErrorSaysInterruptedAfterASignal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := stepError(ctx, setupStepInstall, errors.New("helm upgrade: exit 1"))

	require.ErrorIs(t, err, ErrSetupIncomplete)
	require.ErrorContains(t, err, "step install was interrupted")
	require.NotContains(t, err.Error(), "Fix the cause")
}

func TestStepErrorNamesTheCause(t *testing.T) {
	err := stepError(t.Context(), setupStepInstall, errors.New("helm upgrade: exit 1"))

	require.ErrorContains(t, err, "helm upgrade: exit 1. Fix the cause")
}

func TestSaveRetryTriesAgainWhileTheAPIDoesNotAnswer(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl*get secret*", exit: 1, stderr: "net/http: TLS handshake timeout"}})
	savedRetry, savedInterval := stateSaveRetry, stateSaveInterval
	stateSaveRetry, stateSaveInterval = time.Second, 10*time.Millisecond
	t.Cleanup(func() { stateSaveRetry, stateSaveInterval = savedRetry, savedInterval })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := (&setupState{}).saveRetry(ctx, testKube())

	require.ErrorContains(t, err, "TLS handshake timeout")
	require.Greater(t, len(loggedCalls(t, calls)), 1, "a cancelled context still tries again")
}
