package output

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// MicrocreditsPerCredit is the number of units of the API in one credit.
	MicrocreditsPerCredit = 1_000_000

	// PersonalUsageNotMeasured is the text in place of AI amounts per person on an installation that does not measure them.
	PersonalUsageNotMeasured = "This installation does not measure AI use per person. See Settings > Budgets in the web app."

	microcreditsPerHundredth = MicrocreditsPerCredit / 100
	hundredthsPerCredit      = 100
	wholeCreditsFrom         = 100 * hundredthsPerCredit
)

// Credits writes an amount of millionths of a credit with its unit, such as "4.2 credits".
func Credits(microcredits int64) string {
	amount := CreditAmount(microcredits)
	if amount == "1" {
		return "1 credit"
	}
	return amount + " credits"
}

// CreditAmount writes an amount of millionths of a credit without its unit, as the web app does: whole credits from
// 100, two decimals below, and "<0.01" for a smaller amount. A negative amount counts as 0.
func CreditAmount(microcredits int64) string {
	microcredits = max(microcredits, 0)
	if microcredits > 0 && microcredits < microcreditsPerHundredth {
		return "<0.01"
	}

	hundredths := (microcredits + microcreditsPerHundredth/2) / microcreditsPerHundredth
	if hundredths >= wholeCreditsFrom {
		return groupThousands((microcredits + MicrocreditsPerCredit/2) / MicrocreditsPerCredit)
	}
	return strconv.FormatFloat(float64(hundredths)/hundredthsPerCredit, 'f', -1, 64)
}

// Dollars writes an amount of cents, such as "$4.20". A negative amount counts as 0.
func Dollars(cents int64) string {
	cents = max(cents, 0)
	return fmt.Sprintf("$%s.%02d", groupThousands(cents/100), cents%100)
}

func groupThousands(n int64) string {
	digits := strconv.FormatInt(n, 10)
	head := len(digits) % 3
	groups := make([]string, 0, len(digits)/3+1)
	if head > 0 {
		groups = append(groups, digits[:head])
	}
	for i := head; i < len(digits); i += 3 {
		groups = append(groups, digits[i:i+3])
	}
	return strings.Join(groups, ",")
}
