package output

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
)

// Column is one column of a table, or one line of a record.
type Column struct {
	Header string
	// Fields are the JSON fields that give the value. The first field with a value is shown. A field can name a
	// nested field with dots, such as "finding.id".
	Fields []string
	// Line is a JSON field with a line number. When it is above zero, the value is shown as value:line.
	Line string
	// Credits shows a number of millionths of a credit in credits.
	Credits bool
	// Width is the most characters the cell shows. Zero means DefaultWidth.
	Width int
}

// Table says how to show a JSON document in the table format. With Columns, each element of the Rows array is one
// row. With Record, the object at Object is shown as one line per column. A zero Table selects the generic table.
type Table struct {
	// Rows is the field that holds the row array. Empty means the document is the array.
	Rows    string
	Columns []Column
	// Object is the field that holds the record. Empty means the document is the record.
	Object string
	Record []Column
	// Summary returns a line to show after the rows, or "" for none.
	Summary func(doc map[string]any) string
}

// DefaultWidth is the most characters that a table cell shows when its column sets no width.
const DefaultWidth = 60

// summaryWidth is the most characters of the line after the rows.
const summaryWidth = 200

// genericColumnLimit is the most columns that the generic table shows for an array of objects.
const genericColumnLimit = 8

// preferredColumns come first, in this order, when the generic table picks columns.
var preferredColumns = []string{
	"id", "name", "title", "status", "state", "severity", "priority", "type", "repository", "createdAt", "updatedAt",
}

func writeTable(w io.Writer, data []byte, t Table) error {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("read the response as JSON: %w", err)
	}

	switch {
	case len(t.Columns) > 0:
		rows, _ := lookup(doc, t.Rows).([]any)
		if err := writeRows(w, rows, t.Columns); err != nil {
			return err
		}
	case len(t.Record) > 0:
		record, _ := lookup(doc, t.Object).(map[string]any)
		if err := writeRecord(w, record, t.Record); err != nil {
			return err
		}
	default:
		return writeGeneric(w, doc)
	}

	if obj, ok := doc.(map[string]any); ok && t.Summary != nil {
		if line := t.Summary(obj); line != "" {
			fmt.Fprintln(w, Cell(line, summaryWidth))
		}
	}
	return nil
}

// writeGeneric shows an array of objects as rows, an object with one array field as the rows of that array, and any
// other object as key and value lines.
func writeGeneric(w io.Writer, doc any) error {
	switch v := doc.(type) {
	case []any:
		return writeRows(w, v, genericColumns(v))
	case map[string]any:
		if field, ok := soleArray(v); ok {
			rows := v[field].([]any)
			return writeRows(w, rows, genericColumns(rows))
		}
		return writeKeyValues(w, v)
	default:
		fmt.Fprintln(w, Cell(v, 0))
		return nil
	}
}

func writeRows(w io.Writer, rows []any, columns []Column) error {
	if len(rows) == 0 {
		fmt.Fprintln(w, "No results")
		return nil
	}
	if len(columns) == 0 {
		for _, row := range rows {
			fmt.Fprintln(w, Cell(row, 0))
		}
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	headers := make([]string, len(columns))
	for i, c := range columns {
		headers[i] = Cell(strings.ToUpper(c.Header), 0)
	}
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, row := range rows {
		cells := make([]string, len(columns))
		for i, c := range columns {
			cells[i] = columnValue(row, c)
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	return tw.Flush()
}

func writeRecord(w io.Writer, record map[string]any, columns []Column) error {
	if record == nil {
		fmt.Fprintln(w, "No results")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range columns {
		value := columnValue(record, c)
		if value == "" {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\n", c.Header, value)
	}
	return tw.Flush()
}

func writeKeyValues(w io.Writer, obj map[string]any) error {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tVALUE")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\n", Cell(k, 0), Cell(obj[k], 0))
	}
	return tw.Flush()
}

// soleArray returns the name of the only array field of obj. Fields that are not objects or arrays, such as a total
// or a version, are allowed next to it.
func soleArray(obj map[string]any) (string, bool) {
	found := ""
	for k, v := range obj {
		switch v.(type) {
		case []any:
			if found != "" {
				return "", false
			}
			found = k
		case map[string]any:
			return "", false
		}
	}
	return found, found != ""
}

// genericColumns returns the columns for an array of objects: the fields that hold a text, number or true/false
// value in any row, preferred fields first, at most genericColumnLimit.
func genericColumns(rows []any) []Column {
	seen := map[string]bool{}
	for _, row := range rows {
		obj, ok := row.(map[string]any)
		if !ok {
			return nil
		}
		for k, v := range obj {
			switch v.(type) {
			case string, float64, bool:
				seen[k] = true
			}
		}
	}

	var keys []string
	for _, k := range preferredColumns {
		if seen[k] {
			keys = append(keys, k)
		}
	}
	var rest []string
	for k := range seen {
		if !slices.Contains(preferredColumns, k) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	keys = append(keys, rest...)
	if len(keys) > genericColumnLimit {
		keys = keys[:genericColumnLimit]
	}

	columns := make([]Column, len(keys))
	for i, k := range keys {
		columns[i] = Column{Header: k, Fields: []string{k}}
	}
	return columns
}

func columnValue(row any, c Column) string {
	for _, field := range c.Fields {
		value := lookup(row, field)
		if isEmpty(value) {
			continue
		}
		text := formatValue(value)
		if microcredits, ok := value.(float64); c.Credits && ok {
			text = CreditAmount(int64(microcredits))
		}
		if line, ok := lookup(row, c.Line).(float64); c.Line != "" && ok && line > 0 {
			text = fmt.Sprintf("%s:%d", text, int64(line))
		}
		return Cell(text, c.Width)
	}
	return ""
}

// lookup returns the value at a dotted path in doc, or doc itself for an empty path.
func lookup(doc any, path string) any {
	if path == "" {
		return doc
	}
	for part := range strings.SplitSeq(path, ".") {
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		doc = obj[part]
	}
	return doc
}

func isEmpty(v any) bool {
	switch val := v.(type) {
	case nil:
		return true
	case string:
		return val == ""
	case []any:
		return len(val) == 0
	default:
		return false
	}
}

func formatValue(v any) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case string:
		return val
	case float64:
		if val == float64(int64(val)) {
			return fmt.Sprintf("%d", int64(val))
		}
		return fmt.Sprintf("%g", val)
	case bool:
		return fmt.Sprintf("%t", val)
	case []any:
		return fmt.Sprintf("[%d items]", len(val))
	case map[string]any:
		return fmt.Sprintf("{%d keys}", len(val))
	default:
		return fmt.Sprintf("%v", val)
	}
}
