package output

import "context"

// WorkPage is one page of a read-only platform list. Load keeps the query scope.
type WorkPage struct {
	Title, Scope, Text string
	State, NextState   string
	Number             int
	More, Unpaged      bool
	Empty              string
	Items              []WorkItem
	Reviews            func(context.Context) (*WorkPage, error)
	Load               func(context.Context, int, string) (*WorkPage, error)
}

// WorkItem holds display labels and the read that opens this item.
type WorkItem struct {
	ID, Title, Status, Context string
	Browse                     func(context.Context) (*WorkPage, error)
	Open                       func(context.Context) (string, error)
}
