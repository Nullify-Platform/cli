package auth

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Errors of the organization picker.
var (
	errOrgNotChosen     = errors.New("multiple organizations are available")
	errInvalidSelection = errors.New("invalid selection")
)

// maxPromptAttempts is how many answers the organization prompt reads before it stops.
const maxPromptAttempts = 3

var errNoUsableInstallation = errors.New("none of your organizations is ready for CLI access through the Nullify router - if your instance signs in itself, run 'nullify auth login --host <instance>.nullify.ai'")

// InstallationPicker selects the org a router login starts with: by name or
// id, the one remembered for its host, by prompt, or the only one.
type InstallationPicker struct {
	Name        string
	Interactive bool
	In          io.Reader
	Out         io.Writer
	// Remembered is the org last chosen, used when it is still offered.
	Remembered *OrgPick
}

// routedOrgs returns the orgs a router serves from a usable data host.
func routedOrgs(orgs []Org) []Org {
	routed := make([]Org, 0, len(orgs))
	for _, o := range orgs {
		if o.Host != "" && o.Status != "pending" && o.Status != "unavailable" {
			routed = append(routed, o)
		}
	}
	return routed
}

func orgsOn(orgs []Org, dataHost string) []Org {
	on := make([]Org, 0, len(orgs))
	for _, o := range orgs {
		if o.DataHost() == CredentialKey(dataHost) {
			on = append(on, o)
		}
	}
	return on
}

// Pick returns the selected org from orgs.
func (p InstallationPicker) Pick(orgs []Org) (Org, error) {
	if len(orgs) == 0 {
		return Org{}, errNoUsableInstallation
	}

	if p.Name != "" {
		return findInstallation(orgs, p.Name)
	}

	if p.Remembered != nil {
		for _, o := range orgs {
			if o.Key == p.Remembered.Key && o.ID == p.Remembered.ID {
				return o, nil
			}
		}
	}

	if len(orgs) == 1 {
		return orgs[0], nil
	}

	if !p.Interactive {
		return Org{}, fmt.Errorf("%w (%s) - pass --org <name> to choose one: %s", errOrgNotChosen, installationNames(orgs), orgFlags(orgs))
	}
	return p.prompt(orgs)
}

func findInstallation(orgs []Org, name string) (Org, error) {
	var matches []Org
	for _, o := range orgs {
		if o.Matches(name) {
			matches = append(matches, o)
		}
	}

	switch len(matches) {
	case 0:
		return Org{}, fmt.Errorf("organization %q not found - available: %s", name, installationNames(orgs))
	case 1:
		return matches[0], nil
	default:
		return Org{}, fmt.Errorf("organization name %q matches %d organizations - use its id", name, len(matches))
	}
}

// prompt asks the user to choose one of orgs by number or by name. It asks again after an answer that names no
// organization, up to maxPromptAttempts times.
func (p InstallationPicker) prompt(orgs []Org) (Org, error) {
	fmt.Fprintln(p.Out, "Your login covers several organizations. Select one:")
	for i, o := range orgs {
		fmt.Fprintf(p.Out, "  %d) %s on %s\n", i+1, o, o.DataHost())
	}

	in := bufio.NewReader(p.In)
	for attempt := 1; ; attempt++ {
		fmt.Fprintf(p.Out, "Enter a number [1-%d] or a name: ", len(orgs))
		line, err := in.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return Org{}, fmt.Errorf("read selection: %w", err)
		}
		answer := strings.TrimSpace(line)

		org, choiceErr := choose(orgs, answer)
		switch {
		case choiceErr == nil:
			return org, nil
		case errors.Is(err, io.EOF) || attempt == maxPromptAttempts:
			return Org{}, fmt.Errorf("%w %q - enter a number from 1 to %d, or pass --org <name>: %s", errInvalidSelection, answer, len(orgs), orgFlags(orgs))
		}
		fmt.Fprintf(p.Out, "%s\n", choiceErr)
	}
}

// choose returns the org that answer names by its number in the list, its name or its id.
func choose(orgs []Org, answer string) (Org, error) {
	if n, err := strconv.Atoi(answer); err == nil {
		if n < 1 || n > len(orgs) {
			return Org{}, fmt.Errorf("%d is not in the list", n)
		}
		return orgs[n-1], nil
	}
	if answer == "" {
		return Org{}, errors.New("enter a number or a name")
	}
	return findInstallation(orgs, answer)
}

// orgFlags lists the --org values that choose each of orgs.
func orgFlags(orgs []Org) string {
	flags := make([]string, 0, len(orgs))
	for _, o := range orgs {
		flags = append(flags, "--org "+o.Name)
	}
	return strings.Join(flags, ", ")
}

func installationNames(orgs []Org) string {
	names := make([]string, 0, len(orgs))
	for _, o := range orgs {
		names = append(names, o.Name)
	}
	return strings.Join(names, ", ")
}
