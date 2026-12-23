package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// readRequestBody decodes the JSON request body of a generated command into in.
// It reads --data first, then --data-file (- for stdin), then piped stdin, and
// leaves in unchanged when none is given. It refuses a field that in does not
// have, because the request would drop it and the API could store its default.
func readRequestBody(cmd *cobra.Command, in any) error {
	data, _ := cmd.Flags().GetString("data")
	dataFile, _ := cmd.Flags().GetString("data-file")

	switch {
	case data != "":
		return decodeRequestBody(strings.NewReader(data), "--data", in)
	case dataFile == "-":
		return decodeRequestBody(os.Stdin, "--data-file stdin", in)
	case dataFile != "":
		f, err := os.Open(dataFile)
		if err != nil {
			return fmt.Errorf("open --data-file: %w", err)
		}
		defer f.Close()

		return decodeRequestBody(f, "--data-file", in)
	}

	stat, err := os.Stdin.Stat()
	if err != nil || stat.Mode()&os.ModeCharDevice != 0 {
		return nil
	}

	return decodeRequestBody(os.Stdin, "body from stdin", in)
}

func decodeRequestBody(r io.Reader, source string, in any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	err := dec.Decode(in)
	if err == nil {
		return nil
	}
	if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return fmt.Errorf("decode %s: this version of the CLI does not know the field %s, so no request was sent; remove the field or update the CLI", source, field)
	}

	return fmt.Errorf("decode %s: %w", source, err)
}
