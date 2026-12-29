package engine

import (
	"bytes"
	"path/filepath"
	"regexp"
)

var (
	tsHeader    = regexp.MustCompile(`^(?:'[a-zA-Z0-9_.-]+'|"[a-zA-Z0-9_.-]+")[ \t]*:[ \t]*[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)+,$`)
	tsField     = regexp.MustCompile(`^readonly[ \t]+[\w$]+[ \t]*:[ \t]*[A-Z][\w$]*;$`)
	tsPick      = regexp.MustCompile(`^[\w$]+[ \t]*:[ \t]*Pick<[A-Z][\w$]*,[ \t]*(?:'[\w$]+'|"[\w$]+")(?:[ \t]*\|[ \t]*(?:'[\w$]+'|"[\w$]+"))*>,$`)
	tsEnumEntry = regexp.MustCompile(`^([a-zA-Z_$][\w$]*)[ \t]*=[ \t]*(?:"([\w$]+)"|'([\w$]+)'),?$`)
	tsEnumStart = regexp.MustCompile(`^(?:export[ \t]+)?(?:const[ \t]+)?enum[ \t]+[\w$]+[ \t]*\{$`)
)

func typeScriptReference(path string, data []byte, start, end int) bool {
	switch filepath.Ext(path) {
	case ".ts", ".tsx", ".mts", ".cts":
	default:
		return false
	}

	const lookback = 64 << 10
	const lookahead = 1024

	offset := max(0, start-lookback)
	before := data[offset:start]
	pos := bytes.LastIndexByte(before, '\n') + 1
	if pos == 0 && offset != 0 {
		return false
	}

	tail := data[end:min(len(data), end+lookahead)]
	stop := bytes.IndexByte(tail, '\n')
	if stop < 0 {
		if end+len(tail) != len(data) {
			return false
		}
		stop = len(tail)
	}

	line := bytes.TrimSpace(data[offset+pos : end+stop])
	if tsHeader.Match(line) || tsField.Match(line) || tsPick.Match(line) {
		return true
	}

	entry := tsEnumEntry.FindSubmatch(line)
	if entry == nil || (!bytes.Equal(entry[1], entry[2]) && !bytes.Equal(entry[1], entry[3])) {
		return false
	}

	prefix := before[:pos]
	brace := bytes.LastIndexAny(prefix, "{}")
	if brace < 0 || prefix[brace] != '{' {
		return false
	}

	begin := bytes.LastIndexByte(prefix[:brace], '\n') + 1

	return (begin > 0 || offset == 0) && tsEnumStart.Match(bytes.TrimSpace(prefix[begin:brace+1]))
}
