// Package customcmd reads custom slash commands from Markdown files, in the format of Claude Code: the file name is
// the command name, a subfolder is a namespace, optional YAML front matter gives a description and an argument hint,
// and the body is the prompt, with $ARGUMENTS and $1 to $9 replaced by the arguments.
package customcmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// maxFileBytes is the largest command file that is read.
	maxFileBytes = 64 * 1024
	// maxCommands is the most commands that one folder gives.
	maxCommands = 500
)

// Errors of Load. Each is wrapped with the path of the file.
var (
	ErrBadName     = errors.New("command name may hold only letters, digits, '-' and '_'")
	ErrTooLarge    = errors.New("command file is larger than 64 KiB")
	ErrFrontMatter = errors.New("front matter is not valid YAML")
	ErrDuplicate   = errors.New("another command has the same name")
)

// Scope says where a command comes from.
type Scope string

// The scopes of a command folder.
const (
	ScopeProject Scope = "project"
	ScopeUser    Scope = "user"
)

// Dir is a folder of command files.
type Dir struct {
	Path  string
	Scope Scope
}

// Command is one custom slash command.
type Command struct {
	Name         string
	Namespace    string
	Description  string
	ArgumentHint string
	Body         string
	Scope        Scope
	Path         string
}

// Label returns where the command comes from, for example "project" or "user:frontend".
func (c Command) Label() string {
	if c.Namespace == "" {
		return string(c.Scope)
	}
	return string(c.Scope) + ":" + c.Namespace
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Load reads the commands of dirs. A folder that does not exist gives no commands. When two folders give the same
// name, the first folder wins and the other command is reported as an error. Load returns the commands sorted by name
// and an error for each file that it could not use.
func Load(dirs []Dir) ([]Command, []error) {
	var commands []Command
	var errs []error
	seen := map[string]string{}

	for _, dir := range dirs {
		found, dirErrs := loadDir(dir)
		errs = append(errs, dirErrs...)
		for _, c := range found {
			if first, ok := seen[c.Name]; ok {
				errs = append(errs, fmt.Errorf("%s: /%s: %w (%s)", c.Path, c.Name, ErrDuplicate, first))
				continue
			}
			seen[c.Name] = c.Path
			commands = append(commands, c)
		}
	}
	sort.Slice(commands, func(i, j int) bool { return commands[i].Name < commands[j].Name })
	return commands, errs
}

func loadDir(dir Dir) ([]Command, []error) {
	var commands []Command
	var errs []error

	walkErr := filepath.WalkDir(dir.Path, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && path == dir.Path {
				return nil
			}
			errs = append(errs, fmt.Errorf("read custom commands: %w", err))
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		if len(commands) >= maxCommands {
			return fs.SkipAll
		}
		c, err := readCommand(dir, path)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		commands = append(commands, c)
		return nil
	})
	if walkErr != nil {
		errs = append(errs, fmt.Errorf("read custom commands: %w", walkErr))
	}
	return commands, errs
}

func readCommand(dir Dir, path string) (Command, error) {
	name := strings.TrimSuffix(filepath.Base(path), ".md")
	if !namePattern.MatchString(name) {
		return Command{}, fmt.Errorf("%s: %w", path, ErrBadName)
	}
	info, err := os.Stat(path)
	if err != nil {
		return Command{}, fmt.Errorf("read custom command: %w", err)
	}
	if info.Size() > maxFileBytes {
		return Command{}, fmt.Errorf("%s: %w", path, ErrTooLarge)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Command{}, fmt.Errorf("read custom command: %w", err)
	}

	rel, err := filepath.Rel(dir.Path, filepath.Dir(path))
	if err != nil {
		return Command{}, fmt.Errorf("read custom command: %w", err)
	}
	namespace := ""
	if rel != "." {
		namespace = strings.ReplaceAll(filepath.ToSlash(rel), "/", ":")
	}

	meta, body, err := splitFrontMatter(string(data))
	if err != nil {
		return Command{}, fmt.Errorf("%s: %w", path, err)
	}
	description := meta.Description
	if description == "" {
		description = firstLine(body)
	}
	return Command{
		Name:         name,
		Namespace:    namespace,
		Description:  description,
		ArgumentHint: meta.ArgumentHint,
		Body:         body,
		Scope:        dir.Scope,
		Path:         path,
	}, nil
}

type frontMatter struct {
	Description  string `yaml:"description"`
	ArgumentHint string `yaml:"argument-hint"`
}

// splitFrontMatter returns the YAML front matter between the first two "---" lines and the body after it. A file
// that does not start with "---" has no front matter.
func splitFrontMatter(text string) (frontMatter, string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	if !ok {
		return frontMatter{}, strings.TrimSpace(text), nil
	}
	head, body, ok := strings.Cut(rest, "\n---")
	if !ok {
		return frontMatter{}, "", ErrFrontMatter
	}
	var meta frontMatter
	if err := yaml.Unmarshal([]byte(head), &meta); err != nil {
		return frontMatter{}, "", fmt.Errorf("%w: %w", ErrFrontMatter, err)
	}
	return meta, strings.TrimSpace(body), nil
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return strings.TrimSpace(strings.TrimLeft(line, "# "))
}

var placeholder = regexp.MustCompile(`\$(?:ARGUMENTS|[1-9])`)

// Expand returns the prompt of c for args: $ARGUMENTS becomes args, and $1 to $9 become the arguments split at spaces,
// where double or single quotes keep spaces in one argument. A missing argument becomes empty. Only the body is
// expanded, so a "$1" in args stays as it is.
func (c Command) Expand(args string) string {
	fields := splitArgs(args)
	return placeholder.ReplaceAllStringFunc(c.Body, func(s string) string {
		if s == "$ARGUMENTS" {
			return args
		}
		n, _ := strconv.Atoi(s[1:])
		if n > len(fields) {
			return ""
		}
		return fields[n-1]
	})
}

func splitArgs(s string) []string {
	var fields []string
	var current strings.Builder
	var quote rune
	inField := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			current.WriteRune(r)
		case r == '"' || r == '\'':
			quote, inField = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inField {
				fields = append(fields, current.String())
				current.Reset()
				inField = false
			}
		default:
			current.WriteRune(r)
			inField = true
		}
	}
	if inField {
		fields = append(fields, current.String())
	}
	return fields
}
