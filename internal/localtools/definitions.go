package localtools

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Tool names as the client declares them. The server shows them to the model with a local_ prefix.
const (
	toolRead  = "read"
	toolWrite = "write"
	toolEdit  = "edit"
	toolGlob  = "glob"
	toolGrep  = "grep"
	toolShell = "shell"
)

const readDescription = `Reads a text file on the user's computer and returns its contents with line numbers.

- file_path is an absolute path, or a path relative to the working directory (cwd).
- By default it returns up to {readLines} lines from the start of the file. For a large file, read a range with offset (first line, 1-based) and limit (number of lines, 1 to {readLines}). Read the whole file unless it is large; a file over {readWhole} must be read in ranges, and a file over {readRange} cannot be read.
- Output is in cat -n format: line number, a tab, then the line. The number and the tab are not part of the file. Never put them in {prefix}edit's old_string.
- Lines longer than {lineRunes} characters are cut. When output is cut short, a note at the end gives the offset to continue from.
- Only regular text files can be read. Binary files and folders are refused. Use {prefix}glob to list files.
- Some files need the user's approval: files outside the working directory, and files likely to hold secrets such as .env. If the user declines, do not try to read the file another way.
- {prefix}edit fails on an existing file unless you read it with this tool since the user's last message; a range of the file is enough. {prefix}write fails to replace or append to an existing file unless your reads since the user's last message showed every line in full: a range, a read cut short by the output limit, or a line cut at {lineRunes} characters counts only for the lines it showed in full. You can read several files in a row.`

const writeDescription = `Writes a file on the user's computer.

- file_path is an absolute path, or a path relative to the working directory (cwd). Missing parent folders are created.
- content must be at most {writeSize}. For a larger file, write the first part, then add the rest in parts of at most {writeSize} with append set to true.
- append false (the default) creates the file or replaces all of its contents. append true adds content to the end of a file that you read or wrote since the user's last message.
- Before you replace or append to an existing file, read all of it with {prefix}read since the user's last message. The reads must show every line in full; a line cut at {lineRunes} characters does not count. The write fails if the file changed after you read it.
- To change part of an existing file, use {prefix}edit instead. It sends only the change.
- Use this tool only for new files or full rewrites. Do not create documentation or README files unless the user asks for them.
- An existing file keeps its line endings, byte-order mark and permission bits. It does not keep its owner, extended attributes or hard links, because the new content replaces the file. A new file gets the default permissions (umask).
- The user may need to approve the write. They see the full content or a diff.`

const editDescription = `Replaces exact text in a file on the user's computer.

- file_path is an absolute path, or a path relative to the working directory (cwd).
- Read the file with {prefix}read since the user's last message before you edit it. A range of the file is enough. The edit fails if you did not, or if the file changed after you read it.
- old_string must match the file exactly, including whitespace and indentation. Copy it from the {prefix}read output after the line-number tab. Never include the line-number prefix.
- The edit fails if old_string appears more than once. Add surrounding lines to make it unique, or set replace_all to true to change every occurrence, for example to rename a variable.
- new_string must be different from old_string. To delete text, give an empty new_string.
- old_string and new_string together must be at most {editSize}. Make several smaller edits for a larger change.
- Write \n for line breaks even if the file uses CRLF. The file keeps its own line endings.
- To create a file, use {prefix}write.
- The user may need to approve the edit. They see a diff.`

const globDescription = `Finds files by name pattern on the user's computer. Returns matching paths relative to the search folder, most recently modified first.

- Patterns support ** (any depth), *, ?, [abc] and {a,b}. Examples: **/*.go, src/**/*.{ts,tsx}, cmd/*/main.go.
- path is the folder to search. Leave it out to search the working directory (cwd).
- .git and files ignored by .gitignore are skipped. To look inside an ignored folder, pass that folder as path.
- Files that the user's settings do not let you read, such as credential stores, are left out and counted in a note.
- At most {globPaths} paths are returned. When more files match, a note says so; narrow the pattern.
- Use this tool to find files by name. Use {prefix}grep to search file contents.`

const grepDescription = `Searches file contents on the user's computer with a regular expression.

- Patterns use RE2 syntax (Go regexp), close to ripgrep. Lookaround and backreferences are not supported. Escape literal braces and dots: interface\{\}, foo\.bar.
- path is a file or folder to search. Leave it out to search the working directory (cwd).
- output_mode "files_with_matches" (the default) lists paths. "content" shows matching lines as path:line:text. "count" gives the number of matching lines in each file, then a total.
- Filter files with glob (for example *.go or **/*.{ts,tsx}) or with type (for example go, py, js, ts, rust, java).
- -i makes the search case-insensitive. multiline true lets . match newlines, so a pattern can span lines.
- In content mode, -A, -B and -C (0 to {grepContext}) add context lines, and -n (default true) shows line numbers.
- head_limit (0 to {grepMaxHead}, default {grepHead}; 0 means no count limit) caps how many lines, paths or entries come back. offset skips entries so you can page.
- These are skipped: .git, files ignored by .gitignore, binary files and files over {grepFileSize}. Files that need the user's approval to read, such as .env, are skipped and listed in a note. Files that the user's settings do not let you read are skipped and counted in a note.
- Use this tool for all content searches. Do not run grep or rg with {prefix}shell.`

const shellDescription = `Runs a command with {shell} on the user's computer ({os}/{arch}) and returns its combined stdout and stderr.

- Every command starts in the working directory (cwd). A cd lasts only for that command, so chain commands with && (for example: cd web && npm test). Environment changes do not persist either.
- command must be at most {shellLines} lines and {shellBytes} bytes, so that the user can see all of it before approving. Split longer work into several commands. Quote paths that contain spaces.
- Use the dedicated tools rather than shell equivalents: {prefix}read, not cat, head or tail; {prefix}edit or {prefix}write, not sed or echo >; {prefix}glob, not find or ls -R; {prefix}grep, not grep or rg.
- Environment variables that likely hold secrets are removed: names that end in TOKEN, SECRET, PASSWORD, _KEY, _PASS, _PWD, _AUTH, _COOKIE, _SESSION or WEBHOOK, such as GITHUB_TOKEN and STRIPE_KEY. If a command fails because it needs one, tell the user to run it in their own terminal.
- Commands get no input. A command that waits for input, or opens an editor or a pager, hangs until the timeout. Use non-interactive flags such as git --no-pager, -y and --yes.
- timeout is in milliseconds, from {shellMinMs} to {shellMaxMs}; the default is {shellDefaultMs} ({shellDefaultMinutes}). Servers, watch modes and background jobs are not supported; background processes are stopped when the command ends.
- When output is over {shellKeep}, only the first and the last {shellHead} are kept. To keep all of a large output, redirect it to a file in the working directory and search that file with {prefix}grep.
- In description, say in 5 to 10 words what the command does. The user sees it.
- Most commands need the user's approval. If the user declines, do not retry the same command or a variant of it; ask the user what they want instead.
- Run git commit, git push, or commands that delete or overwrite data only when the user asked for them. Never change git config or skip hooks unless the user asked.`

const readSchema = `{
  "type": "object",
  "properties": {
    "file_path": {"type": "string", "description": "Absolute path, or a path relative to the working directory."},
    "offset": {"type": "integer", "description": "First line to read, 1-based. Use with a large file."},
    "limit": {"type": "integer", "description": "Number of lines to read, 1 to {readLines}."}
  },
  "required": ["file_path"],
  "additionalProperties": false
}`

const writeSchema = `{
  "type": "object",
  "properties": {
    "file_path": {"type": "string", "description": "Absolute path, or a path relative to the working directory."},
    "content": {"type": "string", "description": "Text to write, at most {writeSize}."},
    "append": {"type": "boolean", "description": "true adds content to the end of a file read or written in this turn. Default false."}
  },
  "required": ["file_path", "content"],
  "additionalProperties": false
}`

const editSchema = `{
  "type": "object",
  "properties": {
    "file_path": {"type": "string", "description": "Absolute path, or a path relative to the working directory."},
    "old_string": {"type": "string", "description": "Exact text to replace. Not empty."},
    "new_string": {"type": "string", "description": "Replacement text. old_string and new_string together at most {editSize}."},
    "replace_all": {"type": "boolean", "description": "Replace every occurrence. Default false."}
  },
  "required": ["file_path", "old_string", "new_string"],
  "additionalProperties": false
}`

const globSchema = `{
  "type": "object",
  "properties": {
    "pattern": {"type": "string", "description": "Glob pattern, for example **/*.go."},
    "path": {"type": "string", "description": "Folder to search. Default: the working directory."}
  },
  "required": ["pattern"],
  "additionalProperties": false
}`

const grepSchema = `{
  "type": "object",
  "properties": {
    "pattern": {"type": "string", "description": "RE2 regular expression."},
    "path": {"type": "string", "description": "File or folder to search. Default: the working directory."},
    "glob": {"type": "string", "description": "Only search files whose path matches this glob."},
    "type": {"type": "string", "description": "Only search files of this language.", "enum": {types}},
    "output_mode": {"type": "string", "description": "What to return. Default files_with_matches.", "enum": ["files_with_matches", "content", "count"]},
    "-A": {"type": "integer", "description": "Lines after each match, 0 to {grepContext}. Content mode only."},
    "-B": {"type": "integer", "description": "Lines before each match, 0 to {grepContext}. Content mode only."},
    "-C": {"type": "integer", "description": "Lines before and after each match, 0 to {grepContext}. Content mode only."},
    "-n": {"type": "boolean", "description": "Show line numbers. Default true. Content mode only."},
    "-i": {"type": "boolean", "description": "Case-insensitive search."},
    "multiline": {"type": "boolean", "description": "Let . match newlines so a pattern can span lines."},
    "head_limit": {"type": "integer", "description": "Most entries to return, 0 to {grepMaxHead}. Default {grepHead}; 0 means no count limit."},
    "offset": {"type": "integer", "description": "Entries to skip before head_limit applies. Default 0."}
  },
  "required": ["pattern"],
  "additionalProperties": false
}`

const shellSchema = `{
  "type": "object",
  "properties": {
    "command": {"type": "string", "description": "The command to run, at most {shellLines} lines and {shellBytes} bytes."},
    "description": {"type": "string", "description": "What the command does in 5 to 10 words, at most {descriptionRunes} characters."},
    "timeout": {"type": "integer", "description": "Timeout in milliseconds, {shellMinMs} to {shellMaxMs}. Default {shellDefaultMs}."}
  },
  "required": ["command"],
  "additionalProperties": false
}`

// toolSpec is the declaration of one tool before the environment is filled in.
type toolSpec struct {
	name        string
	description string
	schema      string
}

// limitText fills the limits from limits.go into the descriptions and schemas.
var limitText = strings.NewReplacer(
	"{readLines}", strconv.Itoa(readDefaultLines),
	"{lineRunes}", strconv.Itoa(readMaxLineRunes),
	"{readWhole}", sizeText(readWholeFileMax),
	"{readRange}", sizeText(readRangeFileMax),
	"{writeSize}", sizeText(maxWriteContent),
	"{editSize}", sizeText(maxEditStrings),
	"{globPaths}", strconv.Itoa(globMaxPaths),
	"{grepContext}", strconv.Itoa(grepMaxContext),
	"{grepHead}", strconv.Itoa(grepDefaultHead),
	"{grepMaxHead}", strconv.Itoa(grepMaxHead),
	"{grepFileSize}", sizeText(grepMaxFileBytes),
	"{shellLines}", strconv.Itoa(maxShellLines),
	"{shellBytes}", strconv.Itoa(maxShellCommand),
	"{descriptionRunes}", strconv.Itoa(maxDescription),
	"{shellMinMs}", strconv.FormatInt(shellMinTimeout.Milliseconds(), 10),
	"{shellMaxMs}", strconv.FormatInt(shellMaxTimeout.Milliseconds(), 10),
	"{shellDefaultMs}", strconv.FormatInt(shellDefaultTimeout.Milliseconds(), 10),
	"{shellDefaultMinutes}", plural(int(shellDefaultTimeout/time.Minute), "minute", "minutes"),
	"{shellKeep}", sizeText(shellHeadBytes+shellTailBytes),
	"{shellHead}", sizeText(shellHeadBytes),
)

func toolSpecs() []toolSpec {
	types, err := json.Marshal(fileTypeNames())
	if err != nil {
		panic(err)
	}
	specs := []toolSpec{
		{toolRead, readDescription, readSchema},
		{toolWrite, writeDescription, writeSchema},
		{toolEdit, editDescription, editSchema},
		{toolGlob, globDescription, globSchema},
		{toolGrep, grepDescription, strings.Replace(grepSchema, "{types}", string(types), 1)},
		{toolShell, shellDescription, shellSchema},
	}
	for i := range specs {
		specs[i].description = limitText.Replace(specs[i].description)
		specs[i].schema = limitText.Replace(specs[i].schema)
	}
	return append(append(specs, selfhostedSpec()), browserSpecs()...)
}

// ReadOnlyTool reports whether a read-only executor declares and runs the tool name. A review turn uses only these
// tools.
func ReadOnlyTool(name string) bool {
	return name == toolRead || name == toolGlob || name == toolGrep
}

// hasShell reports whether the shell tool is declared on goos. Windows gets the file tools only.
func hasShell(goos string) bool {
	return goos != "windows"
}

// DefinitionsWithPrefix returns the tools to declare for env, substituting prefix before cross-tool references
// in descriptions (for example "local_" for the hosted WebSocket server, or "" for direct gateway sessions).
func DefinitionsWithPrefix(env Env, prefix string) []Definition {
	return definitionsWithPrefix(env, prefix)
}

// ReadOnlyDefinitionsWithPrefix returns the read-only tool definitions with prefix applied to cross-tool references.
func ReadOnlyDefinitionsWithPrefix(env Env, prefix string) []Definition {
	var out []Definition
	for _, d := range definitionsWithPrefix(env, prefix) {
		if ReadOnlyTool(d.Name) {
			out = append(out, d)
		}
	}
	return out
}

func definitions(env Env) []Definition {
	return definitionsWithPrefix(env, "local_")
}

func definitionsWithPrefix(env Env, prefix string) []Definition {
	r := strings.NewReplacer("{os}", env.OS, "{arch}", env.Arch, "{shell}", shellLabel(), "{prefix}", prefix)
	var out []Definition
	for _, s := range toolSpecs() {
		if s.name == toolShell && !hasShell(env.OS) || env.ReadOnly && !ReadOnlyTool(s.name) ||
			s.name == toolSelfhosted && env.Selfhosted == nil || strings.HasPrefix(s.name, browserToolPrefix) && env.Browser == nil {
			continue
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(s.schema)); err != nil {
			panic(err)
		}
		out = append(out, Definition{
			Name:        s.name,
			Description: r.Replace(s.description),
			InputSchema: json.RawMessage(compact.Bytes()),
		})
	}
	return out
}
