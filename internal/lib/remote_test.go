package lib

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRemote(t *testing.T) {
	tests := []struct {
		name   string
		remote string
		want   Remote
		wantOK bool
	}{
		{name: "a default port is dropped", remote: "https://GitHub.com:443/acme/app.git/", wantOK: true,
			want: Remote{Scheme: "https", Host: "github.com", Path: []string{"acme", "app"}}},
		{name: "another port stays", remote: "ssh://git@bitbucket.example.com:7999/PROJ/app.git", wantOK: true,
			want: Remote{Scheme: "ssh", User: "git", Host: "bitbucket.example.com:7999", Path: []string{"PROJ", "app"}}},
		{name: "the default port of another scheme stays", remote: "ssh://git@ssh.github.com:443/acme/app", wantOK: true,
			want: Remote{Scheme: "ssh", User: "git", Host: "ssh.github.com:443", Path: []string{"acme", "app"}}},
		{name: "a password is reported", remote: "https://jane:secret@example.com/acme/app", wantOK: true,
			want: Remote{Scheme: "https", User: "jane", Password: true, Host: "example.com", Path: []string{"acme", "app"}}},
		{name: "an IPv6 URL", remote: "https://[2001:DB8::1]:8443/acme/app", wantOK: true,
			want: Remote{Scheme: "https", Host: "[2001:db8::1]:8443", Path: []string{"acme", "app"}}},
		{name: "an IPv6 host and a path", remote: "git@[2001:db8::1]:acme/app.git", wantOK: true,
			want: Remote{Scheme: "ssh", User: "git", Host: "[2001:db8::1]", Path: []string{"acme", "app"}}},
		{name: "a space is decoded once", remote: "git@ssh.dev.azure.com:v3/contoso/My%20Project/app", wantOK: true,
			want: Remote{Scheme: "ssh", User: "git", Host: "dev.azure.com", Path: []string{"contoso", "My Project", "_git", "app"}}},
		{name: "a host alias", remote: "work:acme/app", wantOK: true,
			want: Remote{Scheme: "ssh", Host: "work", Path: []string{"acme", "app"}}},
		{name: "an encoded slash", remote: "https://example.com/acme%2Fother/app"},
		{name: "an encoded parent folder", remote: "https://example.com/acme/%2e%2e/app"},
		{name: "a parent folder", remote: "git@example.com:acme/../app"},
		{name: "an empty segment", remote: "https://example.com/acme//app"},
		{name: "a query", remote: "https://example.com/acme/app?next=x"},
		{name: "an encoded line break", remote: "https://example.com/acme/app%0a"},
		{name: "a broken escape", remote: "https://example.com/acme/app%zz"},
		{name: "a host only", remote: "https://example.com/"},
		{name: "a local path", remote: "/srv/git/app.git"},
		{name: "a Windows path", remote: `C:/repos/app`},
		{name: "nothing", remote: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseRemote(tt.remote)
			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.want, got)
		})
	}
}
