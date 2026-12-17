package operator

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// shellWords splits one command line as a shell does, up to a comment, a pipe,
// a redirection or the next command. It does not expand variables.
func shellWords(line string) []string {
	var words []string
	var word strings.Builder
	started := false
	var quote rune
	for _, c := range line {
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(c)
		case c == '\'' || c == '"':
			quote, started = c, true
		case c == ' ' || c == '\t':
			if started {
				words = append(words, word.String())
			}
			word.Reset()
			started = false
		case !started && c == '#', strings.ContainsRune("|>;&", c):
			return words
		default:
			word.WriteRune(c)
			started = true
		}
	}
	if started {
		words = append(words, word.String())
	}
	return words
}

// documentedCommands returns the nullify selfhosted commands in the code
// blocks of a Markdown file, without the program name and the group name.
func documentedCommands(markdown string) [][]string {
	var commands [][]string
	fenced := false
	for line := range strings.Lines(strings.ReplaceAll(markdown, "\\\n", " ")) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
			continue
		}
		words := shellWords(strings.TrimPrefix(line, "$ "))
		if fenced && len(words) > 2 && words[0] == "nullify" && words[1] == "selfhosted" {
			commands = append(commands, words[2:])
		}
	}
	return commands
}

// examples returns the examples in the help text of every command.
func examples(cmd *cobra.Command) string {
	text := "```\n" + cmd.Example + "\n```\n"
	for _, child := range cmd.Commands() {
		text += examples(child)
	}
	return text
}

func TestDocumentedCommandsParse(t *testing.T) {
	guide, err := os.ReadFile("../../docs/selfhosted.md")
	require.NoError(t, err)

	for source, text := range map[string]string{"docs/selfhosted.md": string(guide), "the help text": examples(New(Options{}))} {
		commands := documentedCommands(text)
		require.NotEmpty(t, commands, source)
		for i, args := range commands {
			t.Run(fmt.Sprintf("%s/%d %s", source, i, args[0]), func(t *testing.T) {
				root := New(Options{})
				cmd, rest, err := root.Find(args)
				require.NoError(t, err, args)
				require.True(t, cmd.Runnable(), "%v is not a command that runs", args)
				require.NoError(t, cmd.ParseFlags(rest), args)
				require.NoError(t, cmd.ValidateArgs(cmd.Flags().Args()), args)
			})
		}
	}
}
