package engine

import (
	"bytes"
	"path/filepath"
	"regexp"
)

var (
	tsObjectStart   = regexp.MustCompile(`^(?:(?:export[ \t]+)?(?:const|let|var)[ \t]+[\w$]+[ \t]*=|[\w$]+[ \t]*:|return)[ \t]*\{$`)
	tsTypeStart     = regexp.MustCompile(`^(?:export[ \t]+)?(?:interface[ \t]+[\w$]+|type[ \t]+[\w$]+[ \t]*=)[ \t]*\{$`)
	tsFunctionStart = regexp.MustCompile(`^(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]+[\w$]+[ \t]*\($`)
	tsHeader        = regexp.MustCompile(`^(?:'[a-zA-Z0-9_.-]+'|"[a-zA-Z0-9_.-]+")[ \t]*:[ \t]*[a-z][a-zA-Z_]*(?:\.[a-z][a-zA-Z_]*)*\.(?:token|apiKey|key|secret|password),$`)
	tsField         = regexp.MustCompile(`^readonly[ \t]+[\w$]+[ \t]*:[ \t]*[A-Z][a-zA-Z]*(?:Response|Request|Options|Config|Result);$`)
	tsPick          = regexp.MustCompile(`^[\w$]+[ \t]*:[ \t]*Pick<[A-Z][a-zA-Z]*(?:Response|Request|Options|Config|Result),[ \t]*(?:'[\w$]+'|"[\w$]+")(?:[ \t]*\|[ \t]*(?:'[\w$]+'|"[\w$]+"))*>,$`)
	tsEnumEntry     = regexp.MustCompile(`^([a-z]+(?:_[a-z]+){2,})[ \t]*=[ \t]*(?:"([\w$]+)"|'([\w$]+)'),?$`)
	tsEnumStart     = regexp.MustCompile(`^(?:export[ \t]+)?(?:const[ \t]+)?enum[ \t]+[\w$]+[ \t]*\{$`)
)

func typeScriptReference(path string, data []byte, start, end int) bool {
	switch filepath.Ext(path) {
	case ".ts", ".tsx", ".mts", ".cts":
	default:
		return false
	}

	const lookback = 64 << 10
	const lookahead = 1024

	if start > lookback {
		return false
	}
	before := data[:start]
	pos := bytes.LastIndexByte(before, '\n') + 1
	prefix := before[:pos]
	if bytes.ContainsAny(prefix, "`\\") || bytes.Contains(prefix, []byte("/*")) ||
		(filepath.Ext(path) == ".tsx" && bytes.ContainsRune(prefix, '<')) {
		return false
	}

	open := bytes.LastIndexAny(prefix, "{}()")
	if open < 0 {
		return false
	}
	begin := bytes.LastIndexByte(prefix[:open], '\n') + 1
	declaration := bytes.TrimSpace(prefix[begin : open+1])
	rest, _, _ := bytes.Cut(prefix[open+1:], []byte("\n"))
	if len(bytes.TrimSpace(rest)) != 0 {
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

	line := bytes.TrimSpace(data[pos : end+stop])
	switch {
	case tsHeader.Match(line):
		return tsObjectStart.Match(declaration)
	case tsField.Match(line):
		return tsTypeStart.Match(declaration)
	case tsPick.Match(line):
		return tsFunctionStart.Match(declaration) || tsTypeStart.Match(declaration)
	}

	entry := tsEnumEntry.FindSubmatch(line)
	if entry == nil || (!bytes.Equal(entry[1], entry[2]) && !bytes.Equal(entry[1], entry[3])) {
		return false
	}

	return tsEnumStart.Match(declaration)
}
