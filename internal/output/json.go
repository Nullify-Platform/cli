package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

func printJSON(w io.Writer, data []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		// If indenting fails, print raw
		fmt.Fprintln(w, string(data))
		return nil
	}
	fmt.Fprintln(w, buf.String())
	return nil
}
