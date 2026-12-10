package seccmd

import (
	"context"
	"fmt"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

const (
	// chatAgent is the agent of the usage ledger that records the Nullify chat.
	chatAgent = "MANAGEMENT_CHAT"
	// maxLedgerPages bounds the ledger pages that Usage reads.
	maxLedgerPages = 20
	ledgerPageSize = 100
)

// Usage returns the AI cost of the Nullify chat of the organisation since a time, from the usage ledger. The ledger
// records each chat run without the chat it belongs to, so the cost covers every chat of the organisation and the
// chat ID argument is not used. A role that cannot read the ledger gets an error that names the permission.
func (s *Service) Usage(ctx context.Context, _ string, since time.Time) (string, error) {
	c, err := s.deps.Client(ctx)
	if err != nil {
		return "", err
	}

	runs, usd, complete, err := chatSpend(ctx, c, since)
	if err != nil {
		return "", fmt.Errorf("read the usage ledger: %w", err)
	}

	text := fmt.Sprintf("Nullify chat cost since %s: US$%.2f over %d runs for your whole organisation.", since.Local().Format("2 Jan 15:04"), usd, runs)
	if !complete {
		text += fmt.Sprintf(" This counts only the latest %d runs.", runs)
	}
	text += " The usage ledger does not record which chat a run belongs to, so this is not the cost of this chat alone."
	return text, nil
}

// chatSpend sums the ledger entries of the chat agent since a time. complete is false when there were more pages
// than it reads.
func chatSpend(ctx context.Context, c *api.Client, since time.Time) (int, float64, bool, error) {
	in := api.ListAdminMetricsUsageLedgerInput{
		Agent: new(chatAgent),
		From:  new(since.UTC().Format(time.RFC3339)),
		Limit: new(ledgerPageSize),
	}

	runs, usd := 0, 0.0
	for range maxLedgerPages {
		page, err := c.ListAdminMetricsUsageLedger(ctx, in)
		if err != nil {
			return 0, 0, false, err
		}
		runs, usd = addEntries(page.Entries, runs, usd)
		if page.NextToken == nil || *page.NextToken == "" || len(page.Entries) == 0 {
			return runs, usd, true, nil
		}
		in.Cursor = page.NextToken
	}
	return runs, usd, false, nil
}

func addEntries(entries []models.EndpointsAdminUsageLedgerEntry, runs int, usd float64) (int, float64) {
	for _, e := range entries {
		runs++
		usd += e.Usd
	}
	return runs, usd
}
