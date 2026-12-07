package localtools

import (
	"path"
	"sort"
	"strings"
)

// fileTypes maps a grep type name to base-name globs.
var fileTypes = map[string][]string{
	"c":          {"*.c", "*.h"},
	"cpp":        {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":         {"*.cs"},
	"css":        {"*.css", "*.scss", "*.sass", "*.less"},
	"dart":       {"*.dart"},
	"docker":     {"Dockerfile", "*.dockerfile", "Dockerfile.*"},
	"elixir":     {"*.ex", "*.exs"},
	"go":         {"*.go"},
	"gradle":     {"*.gradle", "*.gradle.kts"},
	"haskell":    {"*.hs"},
	"html":       {"*.html", "*.htm"},
	"java":       {"*.java"},
	"js":         {"*.js", "*.jsx", "*.mjs", "*.cjs"},
	"json":       {"*.json"},
	"kotlin":     {"*.kt", "*.kts"},
	"lua":        {"*.lua"},
	"make":       {"Makefile", "makefile", "GNUmakefile", "*.mk"},
	"md":         {"*.md", "*.markdown"},
	"php":        {"*.php"},
	"proto":      {"*.proto"},
	"py":         {"*.py", "*.pyi"},
	"rb":         {"*.rb"},
	"rust":       {"*.rs"},
	"scala":      {"*.scala"},
	"sh":         {"*.sh", "*.bash", "*.zsh"},
	"sql":        {"*.sql"},
	"svelte":     {"*.svelte"},
	"swift":      {"*.swift"},
	"terraform":  {"*.tf", "*.tfvars", "*.hcl"},
	"toml":       {"*.toml"},
	"ts":         {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"vue":        {"*.vue"},
	"xml":        {"*.xml"},
	"yaml":       {"*.yaml", "*.yml"},
	"javascript": {"*.js", "*.jsx", "*.mjs", "*.cjs"},
	"typescript": {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"python":     {"*.py", "*.pyi"},
}

func fileTypeNames() []string {
	names := make([]string, 0, len(fileTypes))
	for n := range fileTypes {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// matchesType reports whether the base name of rel matches the globs of a grep type.
func matchesType(typ, rel string) bool {
	base := path.Base(rel)
	for _, g := range fileTypes[typ] {
		if ok, _ := path.Match(g, base); ok {
			return true
		}
	}
	return false
}

// binaryExtensions are refused by read and skipped by grep without opening them.
var binaryExtensions = map[string]bool{
	".7z": true, ".a": true, ".avi": true, ".bin": true, ".bmp": true, ".class": true, ".dll": true, ".dmg": true,
	".doc": true, ".docx": true, ".dylib": true, ".ear": true, ".eot": true, ".exe": true, ".gif": true, ".gz": true,
	".ico": true, ".iso": true, ".jar": true, ".jpeg": true, ".jpg": true, ".mov": true, ".mp3": true, ".mp4": true,
	".o": true, ".otf": true, ".parquet": true, ".pdf": true, ".png": true, ".ppt": true, ".pptx": true, ".pyc": true,
	".rar": true, ".so": true, ".sqlite": true, ".sqlite3": true, ".tar": true, ".tgz": true, ".ttf": true,
	".war": true, ".wasm": true, ".webp": true, ".woff": true, ".woff2": true, ".xls": true, ".xlsx": true,
	".xz": true, ".zip": true, ".zst": true, ".db": true,
}

func hasBinaryExtension(p string) bool {
	return binaryExtensions[strings.ToLower(path.Ext(p))]
}
