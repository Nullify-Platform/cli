package integrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// member is one key and value of a JSON object, with the value as it was written.
type member struct {
	key   string
	value json.RawMessage
}

// readObject reads a JSON object and keeps the order of its keys.
func readObject(data []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	open, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if open != json.Delim('{') {
		return nil, fmt.Errorf("want a JSON object, got %v", open)
	}

	var members []member
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		members = append(members, member{key: key.(string), value: value})
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("text after the JSON object")
	}
	return members, nil
}

// writeObject writes members as a JSON object at depth, in their order and two spaces deeper for each level. Each
// value keeps the text that it was read with.
func writeObject(members []member, depth int) ([]byte, error) {
	if len(members) == 0 {
		return []byte("{}"), nil
	}

	inner := strings.Repeat("  ", depth+1)
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, m := range members {
		key, err := json.Marshal(m.key)
		if err != nil {
			return nil, err
		}
		buf.WriteString(inner)
		buf.Write(key)
		buf.WriteString(": ")
		buf.Write(m.value)
		if i < len(members)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString(strings.Repeat("  ", depth))
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// setServer returns data with entry as the server name in the object container. Every other key keeps its value
// and its place. An existing entry with the same value leaves data as it is. Empty data is a new file.
func setServer(data []byte, container, name string, entry any) ([]byte, error) {
	want, err := json.MarshalIndent(entry, strings.Repeat("  ", 2), "  ")
	if err != nil {
		return nil, err
	}

	var top []member
	if len(bytes.TrimSpace(data)) > 0 {
		if top, err = readObject(data); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnreadableConfig, err)
		}
	}

	at := indexOf(top, container)
	var servers []member
	if at >= 0 {
		if servers, err = readObject(top[at].value); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrUnreadableConfig, container, err)
		}
	}

	i := indexOf(servers, name)
	switch {
	case i >= 0 && sameJSON(servers[i].value, want):
		return data, nil
	case i >= 0:
		servers[i].value = want
	default:
		servers = append(servers, member{key: name, value: want})
	}

	inner, err := writeObject(servers, 1)
	if err != nil {
		return nil, err
	}
	if at >= 0 {
		top[at].value = inner
	} else {
		top = append(top, member{key: container, value: inner})
	}
	out, err := writeObject(top, 0)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func indexOf(members []member, key string) int {
	for i, m := range members {
		if m.key == key {
			return i
		}
	}
	return -1
}

// sameJSON reports whether two JSON values are equal, whatever their spacing and key order.
func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
