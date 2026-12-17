package integrate

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	tableHeader      = regexp.MustCompile(`^\s*\[`)
	nullifyTable     = regexp.MustCompile(`^\s*\[\s*mcp_servers\s*\.\s*("nullify"|nullify)\s*\]\s*(#.*)?$`)
	mcpServersTable  = regexp.MustCompile(`^\s*\[\s*mcp_servers\s*\]\s*(#.*)?$`)
	nullifyKeyInline = regexp.MustCompile(`^\s*("nullify"|nullify)\s*=`)
	dottedNullifyKey = regexp.MustCompile(`^\s*mcp_servers\s*\.\s*("nullify"|nullify)\s*[.=]`)
	tomlKey          = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=`)
)

// codexServer is the [mcp_servers.nullify] table that nullify sets: its keys in order, the line of each key, and
// the keys of the other transport, which nullify removes.
type codexServer struct {
	keys  []string
	lines map[string]string
	drop  []string
}

// codexServerFor returns the table of the hosted server at url, or of the local server that command
// starts when url is empty.
func codexServerFor(url string, command []string) codexServer {
	if url != "" {
		return codexServer{keys: []string{"url"}, lines: map[string]string{"url": "url = " + tomlString(url)}, drop: []string{"command", "args", "env", "cwd"}}
	}
	args := make([]string, 0, len(command)-1)
	for _, arg := range command[1:] {
		args = append(args, tomlString(arg))
	}
	return codexServer{
		keys:  []string{"command", "args"},
		lines: map[string]string{"command": "command = " + tomlString(command[0]), "args": "args = [" + strings.Join(args, ", ") + "]"},
		drop:  []string{"url", "bearer_token_env_var", "http_headers", "env_http_headers"},
	}
}

// setCodexServer returns the Codex config.toml text with the [mcp_servers.nullify] table set to srv. Other keys of that table, other tables and comments keep their text and place. A config that defines the
// server in another form is refused, because a second definition would make the file invalid.
func setCodexServer(text string, srv codexServer) (string, error) {
	lines := strings.Split(text, "\n")

	start, inServers := -1, false
	for i, line := range lines {
		switch {
		case nullifyTable.MatchString(line):
			start = i
			inServers = false
		case mcpServersTable.MatchString(line):
			inServers = true
		case tableHeader.MatchString(line):
			inServers = false
		case inServers && nullifyKeyInline.MatchString(line), start < 0 && dottedNullifyKey.MatchString(line):
			return "", fmt.Errorf("%w: line %d defines the nullify server in another form; change it by hand", ErrUnreadableConfig, i+1)
		}
	}

	if start < 0 {
		block := "[mcp_servers.nullify]\n"
		for _, key := range srv.keys {
			block += srv.lines[key] + "\n"
		}
		switch {
		case strings.TrimSpace(text) == "":
			return block, nil
		case strings.HasSuffix(text, "\n"):
			return text + "\n" + block, nil
		default:
			return text + "\n\n" + block, nil
		}
	}

	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if tableHeader.MatchString(lines[i]) {
			end = i
			break
		}
	}

	body := setTOMLKeys(lines[start+1:end], srv)
	out := append(append(append([]string{}, lines[:start+1]...), body...), lines[end:]...)
	return strings.Join(out, "\n"), nil
}

// setTOMLKeys sets the keys of srv in the lines of one table and removes the keys that srv drops. A key that spans
// several lines, such as a long array, is replaced in full. Missing keys go after the header.
func setTOMLKeys(body []string, srv codexServer) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; i < len(body); i++ {
		m := tomlKey.FindStringSubmatch(body[i])
		line, ours, drop := "", false, false
		if m != nil {
			line, ours = srv.lines[m[1]]
			drop = slices.Contains(srv.drop, m[1])
		}
		if !ours && !drop {
			out = append(out, body[i])
			continue
		}

		if ours {
			seen[m[1]] = true
			out = append(out, line)
		}
		for depth := bracketDepth(body[i]); depth > 0 && i+1 < len(body); {
			i++
			depth += bracketDepth(body[i])
		}
	}

	var missing []string
	for _, key := range srv.keys {
		if !seen[key] {
			missing = append(missing, srv.lines[key])
		}
	}
	return append(missing, out...)
}

// bracketDepth counts the [ that a TOML line opens and does not close, outside strings and comments.
func bracketDepth(line string) int {
	depth := 0
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
		case r == '"' || r == '\'':
			quote = r
		case r == '#':
			return depth
		case r == '[':
			depth++
		case r == ']':
			depth--
		}
	}
	return depth
}

// Markers of the block that nullify owns in an AGENTS.md file.
const (
	blockStart = "<!-- nullify:start -->"
	blockEnd   = "<!-- nullify:end -->"
)

// setMarkedBlock returns text with the nullify block set to body. Text outside the markers keeps its place. With no
// block, the block goes at the end.
func setMarkedBlock(text, body string) string {
	block := blockStart + "\n" + strings.TrimRight(body, "\n") + "\n" + blockEnd + "\n"

	start := strings.Index(text, blockStart)
	end := strings.Index(text, blockEnd)
	if start >= 0 && end > start {
		rest := strings.TrimPrefix(text[end+len(blockEnd):], "\n")
		return text[:start] + block + rest
	}

	switch {
	case strings.TrimSpace(text) == "":
		return block
	case strings.HasSuffix(text, "\n"):
		return text + "\n" + block
	default:
		return text + "\n\n" + block
	}
}
