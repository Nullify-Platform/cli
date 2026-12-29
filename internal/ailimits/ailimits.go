// Package ailimits reads the AI use and limits of a person in the unit that the server reports: dollars or credits.
package ailimits

import "github.com/nullify-platform/cli/internal/output"

// Unit is the unit of an AI amount.
type Unit int

const (
	// Credits is the unit of an amount in millionths of a credit.
	Credits Unit = iota
	// Dollars is the unit of an amount in cents.
	Dollars
	// Unavailable marks amounts that the server cannot express in credits now.
	Unavailable
)

const (
	unavailable = "unavailable"
	unlimited   = "unlimited"
)

// Format writes an amount with its unit.
func (u Unit) Format(amount int64) string {
	switch u {
	case Dollars:
		return output.Dollars(amount)
	case Unavailable:
		return unavailable
	default:
		return output.Credits(amount)
	}
}

// PersonalUsage tells whether the installation measures the AI use of each person. A server that does not send
// Measured does measure it.
type PersonalUsage struct {
	Measured *bool `json:"measured"`
}

// NotMeasured reports that the server says it does not measure the AI use of each person.
func (p PersonalUsage) NotMeasured() bool {
	return p.Measured != nil && !*p.Measured
}

// Amounts holds the use and limits of a response. An older server sends the Cents fields only. A newer one sends
// CreditPricingAvailable, and its Microcredits fields count only when that is true.
type Amounts struct {
	CreditPricingAvailable   *bool  `json:"creditPricingAvailable"`
	DailySpentCents          *int64 `json:"dailySpentCents"`
	DailyLimitCents          *int64 `json:"dailyLimitCents"`
	MonthlySpentCents        *int64 `json:"monthlySpentCents"`
	MonthlyLimitCents        *int64 `json:"monthlyLimitCents"`
	DailySpentMicrocredits   int64  `json:"dailySpentMicrocredits"`
	DailyLimitMicrocredits   *int64 `json:"dailyLimitMicrocredits"`
	MonthlySpentMicrocredits int64  `json:"monthlySpentMicrocredits"`
	MonthlyLimitMicrocredits *int64 `json:"monthlyLimitMicrocredits"`
}

// Unit returns the unit in which to show the amounts.
func (a Amounts) Unit() Unit {
	switch {
	case a.CreditPricingAvailable != nil && *a.CreditPricingAvailable:
		return Credits
	case a.CreditPricingAvailable != nil:
		return Unavailable
	case a.DailySpentCents != nil || a.DailyLimitCents != nil || a.MonthlySpentCents != nil || a.MonthlyLimitCents != nil:
		return Dollars
	default:
		return Credits
	}
}

// Daily returns the use and limit of the day.
func (a Amounts) Daily() Period {
	return a.period(a.DailySpentCents, a.DailyLimitCents, a.DailySpentMicrocredits, a.DailyLimitMicrocredits)
}

// Monthly returns the use and limit of the month.
func (a Amounts) Monthly() Period {
	return a.period(a.MonthlySpentCents, a.MonthlyLimitCents, a.MonthlySpentMicrocredits, a.MonthlyLimitMicrocredits)
}

func (a Amounts) period(spentCents, limitCents *int64, spentMicrocredits int64, limitMicrocredits *int64) Period {
	unit := a.Unit()
	if unit == Credits {
		return Period{Unit: unit, Spent: spentMicrocredits, Limit: limitMicrocredits}
	}

	period := Period{Unit: unit, Limit: limitCents}
	if spentCents != nil {
		period.Spent = *spentCents
	}
	return period
}

// SourceAmounts holds the use of one source, such as the chat.
type SourceAmounts struct {
	DailyCents          int64 `json:"dailyCents"`
	MonthlyCents        int64 `json:"monthlyCents"`
	DailyMicrocredits   int64 `json:"dailyMicrocredits"`
	MonthlyMicrocredits int64 `json:"monthlyMicrocredits"`
}

// Format writes the use of the day and of the month in the unit of the response.
func (s SourceAmounts) Format(unit Unit) (daily, monthly string) {
	if unit == Credits {
		return unit.Format(s.DailyMicrocredits), unit.Format(s.MonthlyMicrocredits)
	}
	return unit.Format(s.DailyCents), unit.Format(s.MonthlyCents)
}

// Period is the use and limit of a day or a month. A nil or negative Limit means no limit.
type Period struct {
	Unit  Unit
	Spent int64
	Limit *int64
}

// SpentText writes the use with its unit.
func (p Period) SpentText() string {
	return p.Unit.Format(p.Spent)
}

// LimitText writes the limit with its unit, or "unlimited".
func (p Period) LimitText() string {
	if p.Limit == nil || *p.Limit < 0 {
		return unlimited
	}
	return p.Unit.Format(*p.Limit)
}

// Pair writes the use and a limit that is set in a short form, such as "4.2/25 credits" or "$4.20/$25.00".
func (p Period) Pair() string {
	switch {
	case p.Unit == Unavailable:
		return unavailable
	case p.Unit == Credits && p.Limit != nil:
		return output.CreditAmount(p.Spent) + "/" + output.CreditAmount(*p.Limit) + " credits"
	default:
		return p.SpentText() + "/" + p.LimitText()
	}
}

// Percent returns the share of the limit that is used. It is false when no positive limit is set or the amounts are
// unavailable.
func (p Period) Percent() (int, bool) {
	if p.Unit == Unavailable || p.Limit == nil || *p.Limit <= 0 {
		return 0, false
	}
	return int(p.Spent * 100 / *p.Limit), true
}
