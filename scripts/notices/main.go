// Command notices writes the licence texts of every module that the CLI binary
// contains, on each platform of a release, and of the Go standard library. It
// fails when a module has no licence file, so that a release never omits one.
//
// Usage: go run ./scripts/notices <package> <output file>
package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const ownModules = "github.com/nullify-platform/"

// listFormat prints one line for each package of another module: the path, version and folder of its module, and the
// folder of the package.
const listFormat = `{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{"\t"}}{{$.Dir}}{{end}}{{end}}`

// platforms are the goos values of .goreleaser.yaml. The architecture changes no module.
var platforms = []string{"linux", "darwin", "windows"}

var licenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|copyright|notice|patents)([._-].*)?$`)

var (
	errUsage     = errors.New("usage: notices <package> <output file>")
	errNoLicence = errors.New("no licence file")
)

type module struct {
	name     string
	dir      string
	packages []string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 2 {
		return errUsage
	}

	modules := map[string]*module{}
	for _, goos := range platforms {
		listed, err := goOutput(goos, "list", "-deps", "-f", listFormat, args[0])
		if err != nil {
			return err
		}
		addPackages(modules, listed)
	}
	root, err := goOutput("", "env", "GOROOT")
	if err != nil {
		return err
	}
	version, err := goOutput("", "env", "GOVERSION")
	if err != nil {
		return err
	}
	root = strings.TrimSpace(root)
	modules[root] = &module{name: "Go standard library " + strings.TrimSpace(version), dir: root, packages: []string{root}}

	text, err := notices(modules)
	if err != nil {
		return err
	}
	return os.WriteFile(args[1], text, 0o644)
}

func goOutput(goos string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if goos != "" {
		cmd.Env = append(cmd.Env, "GOOS="+goos)
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w", args[0], err)
	}
	return string(out), nil
}

// addPackages adds the lines that listFormat prints to modules, by the folder of the module.
func addPackages(modules map[string]*module, listed string) {
	for line := range strings.Lines(listed) {
		fields := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if len(fields) != 4 || strings.HasPrefix(fields[0], ownModules) {
			continue
		}
		dir := fields[2]
		if modules[dir] == nil {
			modules[dir] = &module{name: strings.TrimSpace(fields[0] + " " + fields[1]), dir: dir}
		}
		modules[dir].packages = append(modules[dir].packages, fields[3])
	}
}

func notices(modules map[string]*module) ([]byte, error) {
	var text bytes.Buffer
	text.WriteString("The Nullify CLI contains the software below. Each part has its own licence.\n")

	sorted := make([]*module, 0, len(modules))
	for _, m := range modules {
		sorted = append(sorted, m)
	}
	slices.SortFunc(sorted, func(a, b *module) int { return cmp.Compare(a.name, b.name) })

	for _, m := range sorted {
		files, err := licenceFiles(m)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&text, "\n%s\n%s\n", strings.Repeat("=", 80), m.name)
		for _, file := range files {
			content, err := os.ReadFile(filepath.Join(m.dir, file))
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&text, "\n--- %s\n\n%s\n", filepath.ToSlash(file), bytes.TrimSpace(content))
		}
	}
	return text.Bytes(), nil
}

// licenceFiles returns the licence files of m, relative to its folder: those of the module and those beside or above a
// package that the binary contains, because a module can hold code of somebody else.
func licenceFiles(m *module) ([]string, error) {
	dirs := map[string]bool{m.dir: true}
	for _, dir := range m.packages {
		for ; !dirs[dir] && len(dir) > len(m.dir); dir = filepath.Dir(dir) {
			dirs[dir] = true
		}
	}

	var files []string
	for dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) == ".go" || !licenceFile.MatchString(entry.Name()) {
				continue
			}
			file, err := filepath.Rel(m.dir, filepath.Join(dir, entry.Name()))
			if err != nil {
				return nil, err
			}
			files = append(files, file)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoLicence, m.name)
	}
	slices.Sort(files)
	return files, nil
}
