package permissions

import (
	"net/url"
	"path"
	"path/filepath"
	"strings"
)

// curlValueOptions are the long curl options that take the next word as their value, from curl --help all of curl
// 8.7. curl reads every other word that is not an option as a URL. A later curl can add an option that takes a
// value; the checks then read its value as a URL, which only makes them ask more often.
var curlValueOptions = map[string]bool{
	"--abstract-unix-socket": true, "--alt-svc": true, "--aws-sigv4": true, "--cacert": true, "--capath": true,
	"--cert": true, "--cert-type": true, "--ciphers": true, "--config": true, "--connect-timeout": true,
	"--connect-to": true, "--continue-at": true, "--cookie": true, "--cookie-jar": true, "--create-file-mode": true,
	"--crlfile": true, "--curves": true, "--data": true, "--data-ascii": true, "--data-binary": true,
	"--data-raw": true, "--data-urlencode": true, "--delegation": true, "--dns-interface": true,
	"--dns-ipv4-addr": true, "--dns-ipv6-addr": true, "--dns-servers": true, "--doh-url": true, "--dump-header": true,
	"--egd-file": true, "--engine": true, "--etag-compare": true, "--etag-save": true, "--expect100-timeout": true,
	"--form": true, "--form-string": true, "--ftp-account": true, "--ftp-alternative-to-user": true,
	"--ftp-method": true, "--ftp-port": true, "--ftp-ssl-ccc-mode": true, "--happy-eyeballs-timeout-ms": true,
	"--haproxy-clientip": true, "--header": true, "--help": true, "--hostpubmd5": true, "--hostpubsha256": true,
	"--hsts": true, "--interface": true, "--ipfs-gateway": true, "--json": true, "--keepalive-time": true,
	"--key": true, "--key-type": true, "--krb": true, "--libcurl": true, "--limit-rate": true, "--local-port": true,
	"--login-options": true, "--mail-auth": true, "--mail-from": true, "--mail-rcpt": true, "--max-filesize": true,
	"--max-redirs": true, "--max-time": true, "--netrc-file": true, "--noproxy": true, "--oauth2-bearer": true,
	"--output": true, "--output-dir": true, "--parallel-max": true, "--pass": true, "--pinnedpubkey": true,
	"--preproxy": true, "--proto": true, "--proto-default": true, "--proto-redir": true, "--proxy": true,
	"--proxy-cacert": true, "--proxy-capath": true, "--proxy-cert": true, "--proxy-cert-type": true,
	"--proxy-ciphers": true, "--proxy-crlfile": true, "--proxy-header": true, "--proxy-key": true,
	"--proxy-key-type": true, "--proxy-pass": true, "--proxy-pinnedpubkey": true, "--proxy-service-name": true,
	"--proxy-tls13-ciphers": true, "--proxy-tlsauthtype": true, "--proxy-tlspassword": true, "--proxy-tlsuser": true,
	"--proxy-user": true, "--pubkey": true, "--quote": true, "--random-file": true, "--range": true, "--rate": true,
	"--referer": true, "--request": true, "--request-target": true, "--resolve": true, "--retry": true,
	"--retry-delay": true, "--retry-max-time": true, "--sasl-authzid": true, "--service-name": true, "--socks4": true,
	"--socks4a": true, "--socks5": true, "--socks5-gssapi-service": true, "--socks5-hostname": true,
	"--speed-limit": true, "--speed-time": true, "--stderr": true, "--telnet-option": true, "--tftp-blksize": true,
	"--time-cond": true, "--tls-max": true, "--tls13-ciphers": true, "--tlsauthtype": true, "--tlspassword": true,
	"--tlsuser": true, "--trace": true, "--trace-ascii": true, "--trace-config": true, "--unix-socket": true,
	"--upload-file": true, "--url": true, "--url-query": true, "--user": true, "--user-agent": true,
	"--variable": true, "--write-out": true,
}

// curlValueLetters are the short curl options that take a value: the rest of the word, or the next word.
const curlValueLetters = "EKCbcdDFPHhmoUQreXYytzTuAwx"

// curlOptionNames maps the short curl options that the checks need to their long names.
var curlOptionNames = map[string]string{
	"-K": "--config", "-T": "--upload-file", "-w": "--write-out", "-g": "--globoff", "-O": "--remote-name",
	"-J": "--remote-header-name", "-n": "--netrc", "-:": "--next",
}

// curlCall is what the checks need to know about the words of one curl call.
type curlCall struct {
	urls       []string // the words that curl reads as URLs, and the values of --url
	uploads    []string // the values of -T
	outputDirs []string // the values of --output-dir
	readsMore  bool     // -K reads a config file, --netrc reads ~/.netrc, or --variable %NAME reads the environment
	writesMore bool     // -J writes to a file that the server names, or -w %output{} writes to a file
	remoteName bool     // -O or --remote-name-all writes to a file named as the remote file
	globOff    bool     // -g turns URL globs off for all URLs: no --no-globoff and no --next
}

// parseCurl reads the options and URLs of a curl call.
func parseCurl(words []string) curlCall {
	var c curlCall
	globOff, globOn := false, false
	option := func(name, value string) {
		if long, ok := curlOptionNames[name]; ok {
			name = long
		}
		switch name {
		case "--config", "--netrc", "--netrc-optional":
			c.readsMore = true
		case "--variable":
			c.readsMore = c.readsMore || strings.HasPrefix(value, "%")
		case "--remote-header-name":
			c.writesMore = true
		case "--write-out":
			c.writesMore = c.writesMore || strings.Contains(value, "%output{")
		case "--url":
			c.urls = append(c.urls, value)
		case "--upload-file":
			c.uploads = append(c.uploads, value)
		case "--output-dir":
			c.outputDirs = append(c.outputDirs, value)
		case "--remote-name", "--remote-name-all":
			c.remoteName = true
		case "--globoff":
			globOff = true
		case "--no-globoff", "--next":
			globOn = true
		}
	}
	for i := 1; i < len(words); i++ {
		w := words[i]
		switch {
		case strings.HasPrefix(w, "--"):
			value := ""
			if curlValueOptions[w] && i+1 < len(words) {
				i++
				value = words[i]
			}
			option(w, value)
		case strings.HasPrefix(w, "-") && len(w) > 1:
			for j := 1; j < len(w); j++ {
				name := "-" + w[j:j+1]
				if !strings.Contains(curlValueLetters, w[j:j+1]) {
					option(name, "")
					continue
				}
				value := w[j+1:]
				if value == "" && i+1 < len(words) {
					i++
					value = words[i]
				}
				option(name, value)
				break
			}
		default:
			c.urls = append(c.urls, w)
		}
	}
	c.globOff = globOff && !globOn
	return c
}

// curlCallOK reports whether a curl call that a wildcard rule matched is safe to allow without asking in every
// folder that the command can be in. A call asks when it can send or write a file that no word names as a path: a
// URL or an upload with a glob ([] or {}) that curl expands itself, a config file (-K) that can name other files,
// ~/.netrc (--netrc), an environment variable (--variable %NAME), a file that the server names (-J) or that a
// write-out format names (-w %output{}). The file that -O writes is named as the last part of each URL, so that
// name must be safe to write.
func (e *engineImpl) curlCallOK(words, dirs []string) bool {
	c := parseCurl(words)
	if c.readsMore || c.writesMore {
		return false
	}
	if !c.globOff {
		for _, w := range append(append([]string(nil), c.urls...), c.uploads...) {
			if strings.ContainsAny(w, "[]{}") {
				return false
			}
		}
	}
	if !c.remoteName {
		return true
	}
	for _, u := range c.urls {
		for _, name := range curlRemoteNames(u) {
			targets := []string{name}
			for _, d := range c.outputDirs {
				targets = append(targets, filepath.Join(d, name))
			}
			for _, t := range targets {
				if !e.wildcardWordOK(dirs, t) {
					return false
				}
			}
		}
	}
	return true
}

// curlRemoteNames returns the file name that curl -O writes for a URL, the last part of its path as written, and
// the same name with percent escapes decoded. It returns nil for a URL with no file name.
func curlRemoteNames(u string) []string {
	if _, rest, found := strings.Cut(u, "://"); found {
		u = rest
		if _, p, found := strings.Cut(u, "/"); found {
			u = p
		} else {
			u = ""
		}
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	name := path.Base("/" + u)
	if name == "/" || strings.HasSuffix(u, "/") {
		return nil
	}
	out := []string{name}
	if decoded, err := url.PathUnescape(name); err == nil && decoded != name {
		out = append(out, decoded)
	}
	return out
}
