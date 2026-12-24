package models

import (
	"bytes"
	"encoding/json"
)

// UnmarshalJSON decodes an action item from any supported server version.
// Older servers send viewerCan as an object of booleans, not as a list of
// actions. ViewerCan is nil for these servers.
func (i *EndpointsActionItem) UnmarshalJSON(data []byte) error {
	type fields EndpointsActionItem
	item := struct {
		*fields
		ViewerCan json.RawMessage `json:"viewerCan"`
	}{fields: (*fields)(i)}
	if err := json.Unmarshal(data, &item); err != nil {
		return err
	}

	i.ViewerCan = nil
	if !bytes.HasPrefix(item.ViewerCan, []byte("[")) {
		return nil
	}
	return json.Unmarshal(item.ViewerCan, &i.ViewerCan)
}
