package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestCredentialSourceRanges(t *testing.T) {
	rs, err := Compile([]Rule{{ID: "sample", Kind: KindCredential, Regex: `TOKEN=([a-z0-9]+)`}})
	if err != nil {
		t.Fatal(err)
	}
	value := "abc0299dcb42"
	encoded := base64.StdEncoding.EncodeToString([]byte("TOKEN=" + value))
	for _, tc := range []struct {
		raw     string
		first   int
		decoded bool
	}{
		{"TOKEN=" + value, 7, false},
		{encoded, 1, true},
		{base64.StdEncoding.EncodeToString([]byte(encoded)), 1, true},
		{url.QueryEscape("https://example.test/?TOKEN=" + value), 1, true},
	} {
		hits, err := rs.ScanContext(t.Context(), "a", []byte("header\n  "+tc.raw))
		if err != nil || len(hits) != 1 {
			t.Fatalf("hits=%d err=%v", len(hits), err)
		}
		h := hits[0]
		if h.Secret != value || h.Encoded != tc.decoded || h.StartLine != 2 || h.EndLine != 2 || h.StartColumn != 2+tc.first || h.EndColumn != 2+len(tc.raw) {
			t.Errorf("wrong range for sample of length %d", len(tc.raw))
		}
	}
}

func TestCredentialLimits(t *testing.T) {
	rs, err := Compile([]Rule{{ID: "sample", Kind: KindCredential, Regex: `token=([^ ]+)`}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := rs.ScanContext(ctx, "file", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("scan ignored cancellation")
	}
	if hits, err := rs.ScanContext(t.Context(), "file", []byte(strings.Repeat("token=value ", maxHits+1))); !errors.Is(err, errLimit) || len(hits) != 0 {
		t.Fatal("oversized scan returned partial evidence")
	}
}
