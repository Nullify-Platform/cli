package seccmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const assignedTicketsQuery = `query AssignedTickets {
  issues(first: 100, filter: {
    assignee: {isMe: {eq: true}},
    priority: {in: [1, 2]},
    state: {type: {nin: ["completed", "canceled"]}}
  }) {
    nodes { identifier title url priority }
    pageInfo { hasNextPage }
  }
}`

func linearTickets(ctx context.Context, key string) (ticketBatch, error) {
	body, err := json.Marshal(map[string]string{"query": assignedTicketsQuery})
	if err != nil {
		return ticketBatch{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.linear.app/graphql", bytes.NewReader(body))
	if err != nil {
		return ticketBatch{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", key)
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return ticketBatch{}, fmt.Errorf("could not reach Linear")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ticketBatch{}, fmt.Errorf("request to Linear returned HTTP %d", resp.StatusCode)
	}
	return decodeLinearTickets(resp.Body)
}

func decodeLinearTickets(body io.Reader) (ticketBatch, error) {
	var result struct {
		Errors []json.RawMessage
		Data   struct {
			Issues struct {
				Nodes []struct {
					Identifier, Title, URL string
					Priority               int
				}
				PageInfo struct{ HasNextPage bool }
			}
		}
	}
	if err := json.NewDecoder(io.LimitReader(body, 2<<20)).Decode(&result); err != nil || len(result.Errors) > 0 || result.Data.Issues.Nodes == nil {
		return ticketBatch{}, fmt.Errorf("unable to read assigned Linear tickets")
	}
	batch := ticketBatch{partial: result.Data.Issues.PageInfo.HasNextPage}
	for _, issue := range result.Data.Issues.Nodes {
		if issue.Priority == 1 || issue.Priority == 2 {
			batch.items = append(batch.items, ticket{id: issue.Identifier, title: issue.Title, url: issue.URL, priority: issue.Priority})
		}
	}
	return batch, nil
}
