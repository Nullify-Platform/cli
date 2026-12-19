package transcript

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"charm.land/glamour/v2"
	glamouransi "charm.land/glamour/v2/ansi"
	"charm.land/glamour/v2/styles"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
)

// Item is one finished transcript entry.
type Item interface {
	isItem()
}

// UserItem is a message the user sent.
type UserItem struct {
	Text string
}

// AnswerItem is the final reply of a turn, in markdown.
type AnswerItem struct {
	Markdown string
}

// ToolItem is a finished tool call, sub-task or local tool call.
type ToolItem struct {
	Activity bool
	Name     string
	Summary  string
	Failed   bool
	Nested   bool
	Detail   []DetailLine
}

// DetailKind is the kind of one detail line.
type DetailKind int

const (
	DetailText DetailKind = iota
	DetailContext
	DetailAdd
	DetailDel
)

// DetailLine is one line under a tool item, such as a diff line or a line of command output.
type DetailLine struct {
	Kind DetailKind
	Line int
	Text string
}

// CardsItem holds the answer cards of a reply.
type CardsItem struct {
	Cards []chat.AnswerCard
}

// ResultCardsItem holds the result cards of a reply.
type ResultCardsItem struct {
	Cards []chat.ResultCard
}

// NoticeKind selects how a notice looks.
type NoticeKind int

const (
	NoticeDim NoticeKind = iota
	NoticeError
	NoticeSuccess
)

// NoticeItem is a one-line notice.
type NoticeItem struct {
	Kind NoticeKind
	Text string
}

// DoneItem closes a finished turn.
type DoneItem struct {
	Verb    string
	Elapsed time.Duration
	At      time.Time
}

func (UserItem) isItem()        {}
func (AnswerItem) isItem()      {}
func (ToolItem) isItem()        {}
func (CardsItem) isItem()       {}
func (ResultCardsItem) isItem() {}
func (NoticeItem) isItem()      {}
func (DoneItem) isItem()        {}

// Theme holds the styles of the chat.
type Theme struct {
	Color bool
	// Light is set for a terminal with a light background.
	Light   bool
	Accent  lipgloss.Style
	Muted   lipgloss.Style
	Error   lipgloss.Style
	Success lipgloss.Style
	Bold    lipgloss.Style
	Add     lipgloss.Style
	Del     lipgloss.Style
}

// NewTheme returns the chat styles. Without colour every style is plain. The colours are ANSI palette entries, so
// the terminal's own theme applies.
func NewTheme(color bool) Theme {
	if !color {
		plain := lipgloss.NewStyle()
		return Theme{Accent: plain, Muted: plain, Error: plain, Success: plain, Bold: plain, Add: plain, Del: plain}
	}
	return Theme{
		Color:   true,
		Accent:  lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(3)),
		Muted:   lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(246)),
		Error:   lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(1)),
		Success: lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(2)),
		Bold:    lipgloss.NewStyle().Bold(true),
		Add:     lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(2)),
		Del:     lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(1)),
	}
}

// NewLightTheme returns the theme of a terminal with a light background.
func NewLightTheme() Theme {
	t := NewTheme(true)
	t.Light = true
	t.Muted = lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(240))
	t.Accent = lipgloss.NewStyle().Foreground(lipgloss.ANSIColor(4))
	return t
}

// Renderer renders items at a terminal width.
type Renderer struct {
	Theme   Theme
	Verbose bool

	mu       sync.Mutex
	markdown []markdownCacheEntry
}

const maxMarkdownCache = 4

type markdownCacheEntry struct {
	width    int
	renderer *glamour.TermRenderer
}

const (
	maxDetailLines  = 6
	maxCardFacts    = 6
	maxCardBodyRows = 3
)

// Render returns item as terminal text for width columns. Every server string is made safe first.
func (r *Renderer) Render(item Item, width int) string {
	width = max(width, 20)

	switch it := item.(type) {
	case UserItem:
		prompt := ansi.Wrap(chat.SafeText(it.Text), min(width-2, 96), " ")
		return "\n" + r.Theme.Accent.Render("❯ ") + indentRest(r.Theme.Bold.Render(prompt), "  ")
	case AnswerItem:
		if message := chatErrorText(it.Markdown, time.Local); message != it.Markdown {
			return r.notice(NoticeItem{Kind: NoticeError, Text: message}, width)
		}
		if !strings.Contains(it.Markdown, "|") && !strings.Contains(it.Markdown, "\x60\x60\x60") {
			width = min(width, 98)
		}
		lines := strings.Split(r.markdownText(it.Markdown, width-2), "\n")
		for i, line := range lines {
			lines[i] = strings.TrimRight(line, " ")
			if i > 0 && lines[i] != "" {
				lines[i] = "  " + lines[i]
			}
		}
		return "\n" + r.Theme.Accent.Render("▚ ") + strings.Join(lines, "\n")
	case ToolItem:
		return r.tool(it, width)
	case CardsItem:
		return r.cards(it.Cards, width)
	case ResultCardsItem:
		return r.resultCards(it.Cards, width)
	case NoticeItem:
		return r.notice(it, width)
	case DoneItem:
		line := fmt.Sprintf("  ─ %s for %s · done %s", it.Verb, FormatElapsed(it.Elapsed), it.At.Format("15:04"))
		if width < 64 {
			return r.Theme.Muted.Render(line)
		}
		return "\n" + r.Theme.Muted.Render(line)
	default:
		return ""
	}
}

// FormatElapsed returns d as 12s, 3m 4s or 1h 2m.
func FormatElapsed(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

func (r *Renderer) tool(it ToolItem, width int) string {
	if it.Activity {
		line := "  ↳ " + chat.SafeLine(it.Name)
		if it.Summary != "" {
			line += " · " + chat.SafeLine(it.Summary)
		}
		if it.Failed {
			return r.Theme.Error.Render(line)
		}
		return r.Theme.Muted.Render(ansi.Truncate(line, width, "…"))
	}
	prefix := ""
	if it.Nested {
		prefix = "  "
	}

	var b strings.Builder
	bullet := r.Theme.Success.Render("● ")
	if it.Failed {
		bullet = r.Theme.Error.Render("● ")
	}
	b.WriteString(prefix + bullet + r.Theme.Bold.Render(ansi.Truncate(chat.SafeLine(it.Name), width-len(prefix)-2, "…")))

	if it.Summary != "" {
		summary := ansi.Truncate(chat.SafeLine(it.Summary), width-len(prefix)-4, "…")
		if it.Failed {
			summary = r.Theme.Error.Render(summary)
		}
		b.WriteString("\n" + prefix + r.Theme.Muted.Render("  ⎿ ") + summary)
	}

	detail := it.Detail
	hidden := 0
	if !r.Verbose && len(detail) > maxDetailLines {
		hidden = len(detail) - maxDetailLines
		detail = detail[:maxDetailLines]
	}
	for _, line := range detail {
		b.WriteString("\n" + prefix + "    " + r.DetailLine(line, width-len(prefix)-4))
	}
	if hidden > 0 {
		b.WriteString("\n" + prefix + r.Theme.Muted.Render(fmt.Sprintf("    … %d more lines (ctrl+o to show all)", hidden)))
	}
	return b.String()
}

var detailLineReplacer = strings.NewReplacer("\t", "    ", "\n", " ", "\r", " ")

// DetailLine renders one detail line, such as a diff line, for width columns.
func (r *Renderer) DetailLine(line DetailLine, width int) string {
	text := detailLineReplacer.Replace(chat.SafeText(line.Text))
	number := ""
	if line.Line > 0 {
		number = fmt.Sprintf("%4d ", line.Line)
	}
	switch line.Kind {
	case DetailAdd:
		return r.Theme.Add.Render(TruncateCells(number+"+ "+text, width))
	case DetailDel:
		return r.Theme.Del.Render(TruncateCells(number+"- "+text, width))
	case DetailContext:
		return r.Theme.Muted.Render(TruncateCells(number+"  "+text, width))
	default:
		return r.Theme.Muted.Render(TruncateCells(text, width))
	}
}

func chatErrorText(text string, zone *time.Location) string {
	const suffix = " You can still use the action item's controls directly."
	message, ok := strings.CutSuffix(text, suffix)
	if !ok {
		return text
	}
	reason, when, ok := strings.Cut(message, " Try again after ")
	if !ok {
		if strings.HasPrefix(message, "This workspace has reached its ") && strings.HasSuffix(message, " Ask a workspace administrator to review the budget.") {
			return message
		}
		return text
	}
	retry, err := time.Parse("2 Jan 2006, 15:04:05 UTC.", when)
	if err != nil {
		return text
	}
	return reason + " Retry after " + retry.In(zone).Format("2 Jan 2006, 15:04:05 MST") + "."
}

func (r *Renderer) notice(it NoticeItem, width int) string {
	if it.Kind == NoticeError {
		it.Text = chatErrorText(it.Text, time.Local)
	}
	text := ansi.Wrap(chat.SafeText(it.Text), width-2, " ")
	switch it.Kind {
	case NoticeError:
		return r.Theme.Error.Render("✗ " + indentRest(text, "  "))
	case NoticeSuccess:
		return r.Theme.Success.Render("✓ ") + indentRest(text, "  ")
	default:
		return r.Theme.Muted.Render(text)
	}
}

func (r *Renderer) cards(cards []chat.AnswerCard, width int) string {
	var blocks []string
	for _, card := range cards {
		var b strings.Builder
		headline := chat.SafeLine(card.Headline)
		if card.Severity != "" {
			headline += " " + r.Theme.Muted.Render("["+chat.SafeLine(card.Severity)+"]")
		}
		b.WriteString(r.Theme.Accent.Render("▌ ") + r.Theme.Bold.Render(headline))

		for i, fact := range card.Facts {
			if !r.Verbose && i == maxCardFacts {
				b.WriteString("\n  " + r.Theme.Muted.Render("… Ctrl+O for all facts"))
				break
			}
			b.WriteString("\n  " + r.Theme.Muted.Render(chat.SafeLine(fact.Label)+": ") + ansi.Truncate(chat.SafeLine(fact.Value), width-4, "…"))
		}
		for _, text := range []string{card.Callout, card.Body} {
			body := strings.Split(ansi.Wrap(chat.SafeText(text), width-2, " "), "\n")
			for i, row := range body {
				if !r.Verbose && i == maxCardBodyRows {
					b.WriteString("\n  " + r.Theme.Muted.Render("… Ctrl+O for more"))
					break
				}
				if row == "" {
					continue
				}
				b.WriteString("\n  " + row)
			}
		}
		for _, action := range card.Actions {
			b.WriteString("\n  " + chat.SafeLine(action.Label) + r.Theme.Muted.Render(" → ") + safeURL(action.URL))
		}
		if len(card.Options) > 0 {
			prompt := chat.SafeLine(card.OptionsPrompt)
			if prompt == "" {
				prompt = "Reply with:"
			}
			b.WriteString("\n  " + r.Theme.Muted.Render(prompt))
			for i, option := range card.Options {
				fmt.Fprintf(&b, "\n  %d. %s", i+1, chat.SafeLine(option))
			}
		}
		if cta := chat.SafeLine(card.CTA); cta != "" {
			b.WriteString("\n  " + r.Theme.Accent.Render(cta))
		}
		blocks = append(blocks, b.String())
	}
	return strings.Join(blocks, "\n")
}

func (r *Renderer) resultCards(cards []chat.ResultCard, width int) string {
	var lines []string
	for _, card := range cards {
		var data map[string]any
		_ = json.Unmarshal(card.Data, &data)

		parts := []string{resultTitle(card.Type)}
		for _, key := range []string{"ticketKey", "title", "repo", "findingId"} {
			if value, ok := data[key].(string); ok && value != "" {
				parts = append(parts, chat.SafeLine(value))
				break
			}
		}
		if link, ok := data["url"].(string); ok && link != "" {
			parts = append(parts, safeURL(link))
		}
		marker := r.Theme.Success.Render("✓ ")
		if strings.HasSuffix(card.Type, "Reference") {
			marker = r.Theme.Accent.Render("› ")
		}
		lines = append(lines, marker+indentRest(ansi.Wrap(strings.Join(parts, " · "), width-2, " "), "  "))
	}
	return strings.Join(lines, "\n")
}

var resultTitles = map[string]string{
	"campaignCreated":         "Campaign created",
	"campaignUpdated":         "Campaign updated",
	"ticketCreated":           "Ticket created",
	"ticketCommented":         "Ticket commented",
	"ticketClosed":            "Ticket closed",
	"ticketReassigned":        "Ticket reassigned",
	"prAutofixBatch":          "Fix pull requests opened",
	"prCommented":             "Pull request commented",
	"prClosed":                "Pull request closed",
	"prReassigned":            "Pull request reassigned",
	"findingAllowlisted":      "Finding allowlisted",
	"findingUnallowlisted":    "Finding no longer allowlisted",
	"autofixTriggered":        "Fix started",
	"findingEscalated":        "Finding escalated",
	"messageSent":             "Message sent",
	"configUpdated":           "Settings updated",
	"groundRulesUpdated":      "Ground rules updated",
	"userMappingConfirmed":    "User mapping confirmed",
	"actionItemStatusChanged": "Action item updated",
	"teamProposed":            "Team proposed",
	"findingReference":        "Finding",
	"pentestReference":        "Pentest",
	"actionItemReference":     "Action item",
}

func resultTitle(cardType string) string {
	if title, ok := resultTitles[cardType]; ok {
		return title
	}
	return chat.SafeLine(cardType)
}

// safeURL returns the URL as plain text when it is http or https, so the user sees the real target.
func safeURL(raw string) string {
	link := chat.SafeLine(raw)
	if !strings.HasPrefix(link, "https://") && !strings.HasPrefix(link, "http://") {
		return "(link removed)"
	}
	return link
}

// markdownText renders markdown for width columns. Links show their real URL, and images are never loaded. The
// rendered text keeps only colours and web links, because the renderer decodes character references into control
// characters.
func (r *Renderer) markdownText(markdown string, width int) string {
	markdown = chat.SafeText(dropControlReferences(markdown))
	renderer, err := r.markdownRenderer(width)
	if err != nil {
		return ansi.Wrap(markdown, width, " ")
	}
	out, err := renderer.Render(markdown)
	if err != nil {
		return ansi.Wrap(markdown, width, " ")
	}
	return terminalSafe(strings.Trim(out, "\n"))
}

func (r *Renderer) markdownRenderer(width int) (*glamour.TermRenderer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, entry := range r.markdown {
		if entry.width == width {
			if i > 0 {
				copy(r.markdown[1:i+1], r.markdown[0:i])
				r.markdown[0] = entry
			}
			return entry.renderer, nil
		}
	}
	style := styles.NoTTYStyleConfig
	switch {
	case r.Theme.Light:
		style = styles.LightStyleConfig
		style.Code.Color = new("24")
	case r.Theme.Color:
		style = styles.DarkStyleConfig
		style.Code.Color = new("117")
	}
	tr, err := glamour.NewTermRenderer(
		glamour.WithStyles(style),
		glamour.WithWordWrap(width),
		glamour.WithHyperlinkMode(glamouransi.HyperlinkModeAuto),
	)
	if err != nil {
		return nil, err
	}
	entry := markdownCacheEntry{width: width, renderer: tr}
	if len(r.markdown) < maxMarkdownCache {
		r.markdown = append(r.markdown, markdownCacheEntry{})
	}
	copy(r.markdown[1:], r.markdown[:len(r.markdown)-1])
	r.markdown[0] = entry
	return tr, nil
}

func indentRest(s, indent string) string {
	return strings.ReplaceAll(s, "\n", "\n"+indent)
}
