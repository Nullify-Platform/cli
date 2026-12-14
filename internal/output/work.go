package output

import "context"

// WorkPage is one page of a read-only platform list. Load keeps the team and page size.
type WorkPage struct {
	Title, Scope, Text string
	State, NextState   string
	Number             int
	More               bool
	Items              []WorkItem
	Load               func(context.Context, int, string) (*WorkPage, error)
}

// WorkItem holds display labels and the read that opens this item.
type WorkItem struct {
	ID, Title, Status, Context string
	Open                       func(context.Context) (string, error)
}
