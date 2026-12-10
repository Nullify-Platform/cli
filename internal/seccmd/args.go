package seccmd

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// args are the parsed arguments of a slash command.
type args struct {
	flags       map[string]string
	positionals []string
}

// parseArgs splits line on spaces into flags and positionals. A flag in bools takes no value; any other flag takes
// the next word or the value after "=". A flag that is not in bools or values is a usage error.
func parseArgs(line string, bools, values []string) (args, error) {
	out := args{flags: map[string]string{}}
	words := strings.Fields(line)
	for i := 0; i < len(words); i++ {
		word := words[i]
		if !strings.HasPrefix(word, "--") {
			out.positionals = append(out.positionals, word)
			continue
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(word, "--"), "=")
		switch {
		case slices.Contains(bools, name) && !hasValue:
			out.flags[name] = "true"
		case slices.Contains(values, name) && hasValue:
			out.flags[name] = value
		case slices.Contains(values, name) && i+1 < len(words):
			i++
			out.flags[name] = words[i]
		case slices.Contains(values, name):
			return args{}, fmt.Errorf("%w: --%s needs a value", ErrUsage, name)
		default:
			return args{}, fmt.Errorf("%w: unknown option --%s", ErrUsage, name)
		}
	}
	return out, nil
}

// positiveInt returns the value of the flag name as a number of at least 1, or def when the flag is not set.
func (a args) positiveInt(name string, def int) (int, error) {
	v, ok := a.flags[name]
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%w: --%s must be a number of 1 or more", ErrUsage, name)
	}
	return n, nil
}
