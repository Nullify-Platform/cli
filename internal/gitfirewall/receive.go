package gitfirewall

import (
	"bytes"
	"context"
	"errors"
	"strings"
)

// ReceiverRepository reads only the server's bare repository configuration.
func ReceiverRepository(ctx context.Context, dir string) (string, error) {
	r := repository{dir: dir}
	raw, err := r.git(ctx, "", 64, "rev-parse", "--is-bare-repository")
	if err != nil || string(raw) != "true\n" {
		return "", errors.New("check-receive requires a bare Git repository")
	}
	raw, err = r.git(ctx, "", 4096, "config", "--local", "--no-includes", "--null", "--get-all", "nullify.repository")
	if err != nil || bytes.Count(raw, []byte{0}) != 1 || raw[len(raw)-1] != 0 {
		return "", errors.New("configure one canonical nullify.repository URL in the server repository")
	}
	repo := Repository(string(raw[:len(raw)-1]))
	if repo == "" {
		return "", errors.New("invalid server repository URL in nullify.repository")
	}
	return repo, nil
}

// ParseReceive converts the pre-receive protocol to validated updates.
func ParseReceive(data []byte) ([]Update, error) {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return nil, errInput
	}
	var records strings.Builder
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		fields := strings.Split(line, " ")
		if len(fields) != 3 {
			return nil, errInput
		}
		records.WriteString("receive " + fields[1] + " " + fields[2] + " " + fields[0] + "\n")
	}
	return ParseUpdates([]byte(records.String()))
}

// EvaluateReceive inspects objects from quarantine and excludes refs already accepted on this server.
func (p Policy) EvaluateReceive(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check) Decision {
	return p.evaluate(ctx, dir, repo, updates, secrets, dependencies, false, true)
}
