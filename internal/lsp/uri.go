package lsp

import (
	"net/url"
	"path"
	"strings"
)

// pathOfURI returns the local path of a file URI, with "/" separators, or "" for another URI. For windows it reads a
// drive ("file:///c%3A/src" is "C:/src") and a network share ("file://host/share" is "//host/share").
func pathOfURI(uri string, windows bool) string {
	u, err := url.Parse(uri)
	if err != nil || !strings.EqualFold(u.Scheme, "file") || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "\x00") {
		return ""
	}
	p := path.Clean(u.Path)
	if !windows {
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			return ""
		}
		return p
	}

	p = path.Clean(strings.ReplaceAll(u.Path, `\`, "/"))
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "//" + u.Host + p
	}
	if len(p) >= 3 && p[2] == ':' {
		return cleanDrive(p[1:])
	}
	return ""
}

func cleanDrive(p string) string {
	p = strings.ToUpper(p[:1]) + p[1:]
	if len(p) == 2 {
		return p + "/"
	}
	return p
}

// uriOfPath is the reverse of pathOfURI.
func uriOfPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "//"); ok {
		host, share, _ := strings.Cut(rest, "/")
		return (&url.URL{Scheme: "file", Host: host, Path: "/" + share}).String()
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "file://" + (&url.URL{Path: p}).EscapedPath()
}

// within reports whether the path p is the folder dir or is under it. Both use "/" separators.
func within(dir, p string, windows bool) bool {
	if windows {
		dir, p = strings.ToLower(dir), strings.ToLower(p)
	}
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}
