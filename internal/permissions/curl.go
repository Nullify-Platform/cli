package permissions

import (
	"net"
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
	"-J": "--remote-header-name", "-n": "--netrc", "-:": "--next", "-F": "--form",
}

// curlCall is what the checks need to know about the words of one curl call.
type curlCall struct {
	urls       []string // the words that curl reads as URLs, and the values of --url
	uploads    []string // the values of -T
	outputDirs []string // the values of --output-dir
	forms      []string // the values of -F
	readsMore  bool     // -K, --netrc, an --expand- option or a --variable that reads a file or the environment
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
			c.readsMore = c.readsMore || strings.HasPrefix(value, "%") || strings.Contains(value, "@")
		case "--form":
			c.forms = append(c.forms, value)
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
		case strings.HasPrefix(w, "--expand-"):
			c.readsMore = true
			i++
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
// ~/.netrc (--netrc), a variable that reads a file or the environment or an option that expands variables
// (--variable, --expand-), a file that the server names (-J) or that a write-out format names (-w %output{}). It
// also asks for a form value (-F) whose file names curl can read in a way that differs from the plain text (see
// scanCurlForm). The file that -O writes is named as the last part of each URL, so that name must be safe to write.
func (e *engineImpl) curlCallOK(words, dirs []string) bool {
	c := parseCurl(words)
	if c.readsMore || c.writesMore {
		return false
	}
	for _, f := range c.forms {
		if !scanCurlForm(f).plain {
			return false
		}
	}
	if !c.globOff {
		for _, w := range append(append([]string(nil), c.urls...), c.uploads...) {
			if !curlGlobFree(w) {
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

// curlGlobFree reports whether curl reads a URL or an upload name as written: it has no "{" or "}", and each "[" starts
// "[]" or an IPv6 address in brackets, which curl does not expand.
func curlGlobFree(w string) bool {
	for {
		i := strings.IndexAny(w, "[]{}")
		if i < 0 {
			return true
		}
		if w[i] != '[' {
			return false
		}
		end := strings.IndexByte(w[i:], ']')
		if end < 0 || (end > 1 && !curlIPv6(w[i+1:i+end])) {
			return false
		}
		w = w[i+end+1:]
	}
}

// curlIPv6 reports whether the text in brackets is an IPv6 address, with an optional zone id of letters and digits
// after "%25". A curl range glob such as [1-9] holds a "-", which an IPv6 address never does.
func curlIPv6(s string) bool {
	addr, zone, found := strings.Cut(s, "%25")
	if found && (zone == "" || strings.TrimFunc(zone, isASCIIAlnum) != "") {
		return false
	}
	ip := net.ParseIP(addr)
	return ip != nil && strings.Count(addr, ":") >= 2 && !strings.Contains(addr, "-")
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// curlForm holds the files that one curl form value reads.
type curlForm struct {
	files []string
	// plain is false when curl can read a file name in a way that differs from the plain text: a name with white
	// space, a quote, a backslash, a comma, a ";" or a control character, text after the closing quote of a quoted
	// name, or a content type that is not plain.
	plain bool
}

// scanCurlForm reads a curl form value (-F name=content) as curl 8.7 does (tool_formparse.c) and returns the files
// that it reads: each file after "@", the file after "<", and each file of a headers=@ or headers=< parameter. curl
// removes white space around a name that is not quoted, removes the quotes and escapes of a quoted name, and drops
// text after the closing quote up to the next ";" or ",".
func scanCurlForm(value string) curlForm {
	f := curlForm{plain: true}
	_, content, found := strings.Cut(value, "=")
	if !found {
		return f
	}
	switch {
	case strings.HasPrefix(content, "@"):
		for strings.HasPrefix(content, "@") || strings.HasPrefix(content, ",") {
			content = f.part(content[1:], ',', true)
		}
	case strings.HasPrefix(content, "<"):
		f.part(content[1:], 0, true)
	default:
		f.part(content, 0, false)
	}
	return f
}

// part reads one part of a form value: a word and its ";" parameters, up to endchar. It returns the text from the
// separator after the part.
func (f *curlForm) part(s string, endchar byte, dataIsFile bool) string {
	var word string
	word, s = f.word(trimCurlSpace(s), endchar)
	if dataIsFile {
		f.add(word)
	}
	contentType := false
	for strings.HasPrefix(s, ";") {
		s = trimCurlSpace(s[1:])
		switch {
		case !contentType && hasPrefixFold(s, "type="):
			s = trimCurlSpace(s[len("type="):])
			end := curlWordEnd(s, endchar)
			if slash := strings.IndexByte(s, '/'); slash < 0 || slash > end {
				f.plain = false
			}
			s, contentType = s[end:], true
		case hasPrefixFold(s, "headers=@"), hasPrefixFold(s, "headers=<"):
			word, s = f.word(trimCurlSpace(s[len("headers=@"):]), endchar)
			f.add(word)
			contentType = false
		case hasPrefixFold(s, "filename="), hasPrefixFold(s, "encoder="), hasPrefixFold(s, "headers="):
			_, value, _ := strings.Cut(s, "=")
			_, s = f.word(trimCurlSpace(value), endchar)
			contentType = false
		case contentType:
			s = s[curlWordEnd(s, endchar):]
		default:
			_, s = f.word(s, endchar)
		}
	}
	return s
}

// word reads a word up to ";" or endchar. A word in double quotes ends at the closing quote, with the escapes \\ and
// \" applied, and the text after it up to ";" or endchar is dropped. White space at the end of a word that is not
// quoted is removed.
func (f *curlForm) word(s string, endchar byte) (word, rest string) {
	if strings.HasPrefix(s, `"`) {
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			switch {
			case s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"'):
				i++
				b.WriteByte(s[i])
			case s[i] == '"':
				end := i + 1 + curlWordEnd(s[i+1:], endchar)
				if trimCurlSpace(s[i+1:end]) != "" {
					f.plain = false
				}
				return b.String(), s[end:]
			default:
				b.WriteByte(s[i])
			}
		}
	}
	end := curlWordEnd(s, endchar)
	return strings.TrimRight(s[:end], curlSpaces), s[end:]
}

// add keeps a file name and checks that it is plain text.
func (f *curlForm) add(name string) {
	f.files = append(f.files, name)
	if strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 || r == 0x7f || strings.ContainsRune(curlSpaces+`"\,;`, r)
	}) {
		f.plain = false
	}
}

// curlSpaces are the characters that curl reads as white space.
const curlSpaces = " \t\n\v\f\r"

func trimCurlSpace(s string) string {
	return strings.TrimLeft(s, curlSpaces)
}

// curlWordEnd returns the index of the first ";" or endchar in s, or len(s).
func curlWordEnd(s string, endchar byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == ';' || (endchar != 0 && s[i] == endchar) {
			return i
		}
	}
	return len(s)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
