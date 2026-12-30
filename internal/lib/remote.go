package lib

import (
	"net/url"
	"slices"
	"strings"
	"unicode"
)

const azureHost = "dev.azure.com"

// Remote is a git remote URL in parts.
type Remote struct {
	// Scheme is the URL scheme. The user@host:path form gives ssh.
	Scheme string
	User   string
	// Password reports whether the URL holds a password.
	Password bool
	// Host is in lower case. It has a port only when the port is not the default of the scheme.
	Host string
	// Path has the decoded path segments, without the .git suffix.
	Path []string
}

// ParseRemote reads a git remote URL in the scheme://host/path or the user@host:path form. Each form of an Azure
// DevOps Services address becomes dev.azure.com/<organization>/<project>/_git/<name>. ok is false for a local path and
// for an address that is not safe to compare, such as one with an encoded slash or a ".." segment.
func ParseRemote(raw string) (remote Remote, ok bool) {
	raw = strings.TrimSpace(raw)
	if unsafeRemoteText(raw) {
		return Remote{}, false
	}

	var path string
	if strings.Contains(raw, "://") {
		remote, path, ok = parseRemoteURL(raw)
	} else {
		remote, path, ok = parseScpRemote(raw)
	}
	if !ok {
		return Remote{}, false
	}

	for segment := range strings.SplitSeq(strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/"), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || unsafeRemoteText(decoded) || strings.Contains(decoded, "/") {
			return Remote{}, false
		}
		remote.Path = append(remote.Path, decoded)
	}
	last := len(remote.Path) - 1
	remote.Path[last] = strings.TrimSuffix(remote.Path[last], ".git")
	if slices.ContainsFunc(remote.Path, func(segment string) bool {
		return segment == "" || segment == "." || segment == ".."
	}) {
		return Remote{}, false
	}
	return remote.azureServices(), true
}

func unsafeRemoteText(value string) bool {
	return strings.ContainsAny(value, `\?#`) || strings.IndexFunc(value, unicode.IsControl) >= 0
}

func parseRemoteURL(raw string) (Remote, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return Remote{}, "", false
	}
	remote := Remote{Scheme: u.Scheme, User: u.User.Username(), Host: strings.ToLower(u.Hostname())}
	_, remote.Password = u.User.Password()
	if strings.Contains(remote.Host, ":") {
		remote.Host = "[" + remote.Host + "]"
	}
	defaults := map[string]string{"https": "443", "http": "80", "ssh": "22"}
	if port := u.Port(); port != "" && port != defaults[u.Scheme] {
		remote.Host += ":" + port
	}
	return remote, u.EscapedPath(), true
}

// parseScpRemote reads the user@host:path form. A one-letter host is a Windows drive.
func parseScpRemote(raw string) (Remote, string, bool) {
	end := strings.Index(raw, ":")
	if bracket := strings.Index(raw, "]:"); bracket >= 0 {
		end = bracket + 1
	}
	if end < 0 || strings.Contains(raw[:end], "/") {
		return Remote{}, "", false
	}

	host, user := raw[:end], ""
	if at := strings.LastIndex(host, "@"); at >= 0 {
		user, host = host[:at], host[at+1:]
	}
	if len(host) <= 1 {
		return Remote{}, "", false
	}
	return Remote{Scheme: "ssh", User: user, Host: strings.ToLower(host)}, raw[end+1:], true
}

// azureServices gives an Azure DevOps Services address its dev.azure.com form. It returns other addresses unchanged.
func (r Remote) azureServices() Remote {
	path := r.Path
	organization, oldHost := strings.CutSuffix(r.Host, ".visualstudio.com")
	switch {
	case r.Host == "ssh.dev.azure.com" || r.Host == "vs-ssh.visualstudio.com":
		if len(path) == 4 && path[0] == "v3" {
			r.Host, r.Path = azureHost, []string{path[1], path[2], "_git", path[3]}
		}
	case oldHost:
		if strings.EqualFold(path[0], "DefaultCollection") {
			path = path[1:]
		}
		if len(path) == 2 && path[0] == "_git" {
			path = []string{path[1], "_git", path[1]}
		}
		if len(path) == 3 && path[1] == "_git" {
			r.Host, r.Path = azureHost, append([]string{organization}, path...)
		}
	case r.Host == azureHost && len(path) == 3 && path[1] == "_git":
		r.Path = []string{path[0], path[2], "_git", path[2]}
	}
	return r
}

// Hostname returns the host without its port.
func (r Remote) Hostname() string {
	if port := strings.LastIndex(r.Host, ":"); port > strings.LastIndex(r.Host, "]") {
		return r.Host[:port]
	}
	return r.Host
}

// Azure returns the parts of an Azure DevOps Services or Azure DevOps Server address. On a server, organization is the
// path before the project, such as tfs/DefaultCollection.
func (r Remote) Azure() (organization, project, name string, ok bool) {
	n := len(r.Path)
	if n < 3 || r.Path[n-2] != "_git" {
		return "", "", "", false
	}
	return strings.Join(r.Path[:n-3], "/"), r.Path[n-3], r.Path[n-1], true
}

// FullName returns the owner/name that Nullify stores for the repository. The owner is the project in Azure DevOps and
// in Bitbucket Data Center, and the whole group path in GitLab.
func (r Remote) FullName() string {
	if _, project, name, ok := r.Azure(); ok {
		return project + "/" + name
	}
	// Bitbucket Data Center clones from [context path]/scm/<project>/<name>.
	if n := len(r.Path); (n == 3 || n == 4) && r.Path[n-3] == "scm" {
		return r.Path[n-2] + "/" + r.Path[n-1]
	}
	return strings.Join(r.Path, "/")
}
