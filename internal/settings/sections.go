package settings

import "net/http"

func boolean(key, help string) Setting {
	return Setting{Key: key, Kind: Bool, Help: help}
}

func number(key, help string) Setting {
	return Setting{Key: key, Kind: Int, Help: help}
}

func text(key, help string) Setting {
	return Setting{Key: key, Kind: Text, Help: help}
}

func choice(key, help string, choices ...string) Setting {
	return Setting{Key: key, Kind: Text, Help: help, Choices: choices}
}

func list(key, help string, choices ...string) Setting {
	return Setting{Key: key, Kind: List, Help: help, Choices: choices}
}

func document(key, help string) Setting {
	return Setting{Key: key, Kind: JSON, Help: help}
}

func clearable(s Setting) Setting {
	s.clearable = true
	return s
}

func writeOnly(s Setting) Setting {
	s.writeOnly = true
	return s
}

func from(source string, s Setting) Setting {
	s.source = source
	return s
}

func secret(s Setting) Setting {
	s.secret = true
	s.writeOnly = true
	return s
}

var cadences = []string{"daily", "weekly", "fortnightly", "monthly", "on_change", "manual"}

// Sections lists every settings section, in the order in which they are shown.
var Sections = []Section{
	resource{
		path: "/admin/manager/settings", method: http.MethodPut, object: "settings", revision: "expectedUpdatedAt",
		fields: []Setting{
			text("groundRules", "Ways of working, in your own words"),
			boolean("automatedThreatInvestigations", "Investigate new threats without a request"),
			boolean("dailyUpdatesEnabled", "Send the daily update"),
			boolean("weeklyUpdatesEnabled", "Send the weekly update"),
			boolean("actionItemsInAppOnly", "Show action items in Nullify only, and send no chat messages for them"),
			text("primaryContactUserId", "User ID of the person Nullify contacts first"),
			text("appSecTeamId", "Team ID of your security team"),
			number("chatRetentionDays", "Days that chats are kept, 0 to 30"),
			list("blockedActionTypes", "Action types that Nullify must not take"),
			document("workingHours", `Hours in which messages are sent, for example {"default":{"timeZone":"Europe/London","days":["Monday"],"start":"09:00","end":"17:30"},"teams":[]}`),
		},
	}.section("manager", "Ways of working, updates, threat investigations and contacts"),

	resource{
		path: "/manager/groundrules", method: http.MethodPost, object: "groundRules", wrapper: "groundRules", revision: "expectedUpdatedAt",
		carried: []string{
			"id", "createdAt", "updatedAt",
			"disablePRCreation", "disablePRComments", "disablePRClosure",
			"disableTicketCreation", "disableTicketComments", "disableTicketClosure",
			"disableChannelMessages", "disableDirectMessages", "disableReviewerCandidateSelection",
		},
		fields: []Setting{
			boolean("disablePRCreation", "Never open pull requests"),
			boolean("disablePRComments", "Never comment on pull requests"),
			boolean("disablePRClosure", "Never close pull requests"),
			boolean("disableTicketCreation", "Never create tickets"),
			boolean("disableTicketComments", "Never comment on tickets"),
			boolean("disableTicketClosure", "Never close tickets"),
			boolean("disableChannelMessages", "Never post in chat channels"),
			boolean("disableDirectMessages", "Never send direct messages"),
			boolean("disableReviewerCandidateSelection", "Never choose reviewers for pull requests"),
		},
	}.section("ground-rules", "Actions that Nullify must never take"),

	resource{
		path: "/manager/program", method: http.MethodPatch, object: "program",
		carried: []string{
			"autonomy", "announceWindowDays", "minCoveragePerGoal", "maxConcurrentCampaigns",
			"defaultCampaignDays", "reviewCadenceDays", "capacityPerWeek", "capacityPointsPerWeek",
		},
		fields: []Setting{
			choice("autonomy", "Who starts a campaign: you accept each one, it starts after a notice period, or it starts within your limits", "explicit", "announce_with_window", "auto_within_boundaries"),
			number("announceWindowDays", "Days of notice before an announced campaign starts"),
			number("minCoveragePerGoal", "Fewest campaigns for each goal"),
			number("maxConcurrentCampaigns", "Most campaigns that run at the same time"),
			number("defaultCampaignDays", "Length of a campaign in days"),
			number("reviewCadenceDays", "Days between program reviews"),
			clearable(number("capacityPerWeek", "Findings that your teams can fix in a week. Empty removes it")),
			clearable(number("capacityPointsPerWeek", "Story points that your teams can deliver in a week. Empty removes it")),
		},
	}.section("program", "How Nullify plans and starts campaigns"),

	resource{
		path: "/manager/config", method: http.MethodPost, object: "config", wrapper: "config",
		carried: []string{"initialized"},
		fields:  []Setting{boolean("enableActions", "Let Nullify act on findings by itself")},
	}.section("actions", "Whether Nullify acts by itself"),

	resource{
		path: "/manager/escalations/config", method: http.MethodPut, object: "escalation", wrapper: "escalation",
		carried: []string{"mode", "channelId", "channelName"},
		fields: []Setting{
			choice("mode", "Where escalations go", "dm", "channel", "both"),
			text("channelId", "Channel ID, for the modes channel and both"),
			text("channelName", "Channel name, for the modes channel and both"),
		},
	}.section("escalations", "Where Nullify sends an escalation"),

	resource{
		path: "/admin/pr-gate-settings", method: http.MethodPut,
		carried: []string{"minPriority", "allowRequestChangesReviews", "findingsPolicy", "cvssEnforcement"},
		expected: map[string]string{
			"expectedPrScansEnabled":                           "prScansEnabled",
			"expectedPushScansEnabled":                         "pushScansEnabled",
			"expectedFixPullRequestAutoMergeMode":              "fixPullRequestAutoMergeMode",
			"expectedMergeApprovedFixPullRequests":             "mergeApprovedFixPullRequests",
			"expectedMergeUnreviewedDependencyFixPullRequests": "mergeUnreviewedDependencyFixPullRequests",
			"expectedMergeUnreviewedCodeFixPullRequests":       "mergeUnreviewedCodeFixPullRequests",
		},
		complete: func(_, body map[string]any) {
			policy, _ := body["findingsPolicy"].(string)
			body["enabled"] = body["cvssEnforcement"] == true || (policy != "" && policy != "none")
		},
		fields: []Setting{
			boolean("prReviewsEnabled", "Review pull requests"),
			boolean("prScansEnabled", "Scan pull requests"),
			boolean("pushScansEnabled", "Scan the default branch on each push"),
			boolean("allowRequestChangesReviews", "Request changes on a pull request that adds a risk"),
			choice("findingsPolicy", "Block pull requests that add confirmed findings, or none", "none", "confirmed"),
			choice("minPriority", "Lowest finding priority that blocks", "URGENT", "IMPORTANT"),
			choice("minSeverity", "Lowest finding severity that blocks", "ANY", "MEDIUM", "HIGH", "CRITICAL"),
			choice("minSeverityConfidence", "Lowest severity confidence that blocks", "ANY", "MEDIUM", "HIGH"),
			boolean("secretsEnforcement", "Block pull requests that add a secret"),
			boolean("cvssEnforcement", "Block pull requests that add a dependency at or above scaBlockCvssThreshold"),
			{Key: "scaBlockCvssThreshold", Kind: Number, Help: "CVSS score at which a dependency blocks"},
			boolean("failOnIncompleteCoverage", "Fail the check when a scan was not complete"),
			boolean("skipUnlikelyExploitability", "Do not block on a finding that is unlikely to be exploited"),
			boolean("holdUnprovenReachability", "Hold a dependency or container finding until triage decides whether it is reachable"),
			choice("fixPullRequestAutoMergeMode", "When Nullify merges its own fix pull requests: off, on_approval, or without_approval", "off", "on_approval", "without_approval"),
			boolean("mergeApprovedFixPullRequests", "Merge a Nullify fix pull request after your team approves it and every check passes"),
			boolean("mergeUnreviewedDependencyFixPullRequests", "Merge a Nullify dependency fix pull request without an approval, when every check passes"),
			boolean("mergeUnreviewedCodeFixPullRequests", "Merge a low-risk Nullify code fix pull request without an approval, when every check passes"),
			document("dependencyExclusions", `Dependencies that never block, for example [{"ecosystem":"npm","package":"left-pad"}]`),
		},
	}.section("pull-requests", "Pull request and default branch reviews, scans, blocking and merging"),

	resource{
		path: "/scpm/settings", method: http.MethodPut,
		carried: []string{"cooldownEnabled", "cooldownDays"},
		fields: []Setting{
			boolean("cooldownEnabled", "Report dependency versions that are too new"),
			number("cooldownDays", "Days that a new dependency version must wait, 0 to 365"),
			boolean("cooldownWarnOnly", "Report a version that is too new, but do not fail the pull request check"),
			document("cooldownOverrides", `Days to wait in one ecosystem, for example {"npm":10,"pypi":14}`),
			list("acceptedLicenses", "SPDX licences that a project can declare. Empty accepts every licence"),
			document("packageAllowlist", `Packages that do not wait, for example [{"ecosystem":"npm","packageName":"@acme/widget"}]`),
			list("internalNamespaces", "Package names that only your own registry holds: a scope (@acme), a Go host or path (go.acme.com/platform), a Maven group (com.acme), a prefix (acme-*) or an exact name"),
		},
	}.section("dependencies", "New dependency versions, licences and your internal package names"),

	resource{
		path: "/admin/external-writes", method: http.MethodPut, object: "externalWrites", nested: true,
		fields: []Setting{
			boolean("pullRequests", "Open and update pull requests"),
			boolean("pullRequestReviews", "Post pull request reviews and comments"),
			boolean("gitWrites", "Push branches and commits"),
			boolean("tickets", "Create and update tickets"),
			boolean("messaging", "Send chat messages"),
		},
	}.section("external-writes", "What Nullify can write to your connected tools"),

	notifications(),

	resource{
		path: "/admin/integrations/threat-intel/destinations", method: http.MethodPut, object: "destinations",
		fields: []Setting{
			from("tenantSlack.channelId", text("tenantSlackChannelId", "Slack channel ID in your workspace, see nullify integrations slack. Empty removes it")),
			from("microsoftTeams.webhookHost", secret(text("microsoftTeamsWebhookUrl", "Microsoft Teams webhook URL. Only its host is shown. Empty removes it"))),
			from("nullifySharedSlack.enabled", boolean("nullifySharedSlack", "Post to the Slack channel that Nullify shares with you")),
		},
	}.section("threat-notifications", "Where the results of threat investigations go"),

	resource{
		path: "/admin/config/security-owner", method: http.MethodPut,
		carried: []string{"userId", "teamId"},
		fields: []Setting{
			text("userId", "User ID of the person who owns security"),
			text("teamId", "Team ID of the team that owns security"),
		},
	}.section("security-owner", "Who owns security in your organisation"),

	resource{
		path: "/admin/config/routing-exclusions", method: http.MethodPut,
		fields: []Setting{document("users", `People who never get findings or action items, for example [{"providerId":"GitHub","login":"octocat"}]`)},
	}.section("routing", "People who never get work from Nullify"),

	capabilities(),
	sla(),

	resource{
		path: "/admin/fix-effort", method: http.MethodPut, object: "fixEffort", wrapper: "fixEffort",
		carried: []string{"id", "easy", "medium", "hard"},
		fields: []Setting{
			number("easy", "Story points of an easy fix"),
			number("medium", "Story points of a medium fix"),
			number("hard", "Story points of a hard fix"),
		},
	}.section("fix-effort", "Story points for each size of fix"),

	resource{
		path: "/admin/scan-scope", method: http.MethodPut, object: "entitlement",
		fields: []Setting{
			boolean("scopingEnabled", "Scan only the repositories that you enroll"),
			choice("secretsMode", "Enroll repositories for secrets with code, or separately", "follow_code", "independent"),
		},
	}.section("scan-scope", "Which repositories Nullify scans"),

	resource{
		path: "/admin/settings/cspm-scan-cadence", method: http.MethodPut,
		fields: []Setting{choice("cspmScanCadence", "How often Nullify scans your cloud accounts", cadences...)},
	}.section("cloud-scans", "How often Nullify scans your cloud accounts"),

	resource{
		path: "/dast/bughunt/config", method: http.MethodPut, object: "config", wrapper: "config",
		carried: []string{
			"enabled", "cadence", "intensity", "scope", "suites", "credentials", "vulnClasses",
			"ownershipProof", "rulesOfEngagement", "scopeProvenance",
		},
		fields: []Setting{
			boolean("enabled", "Hunt for bugs on a schedule"),
			choice("cadence", "How often a hunt runs", cadences...),
			choice("intensity", "How hard a hunt tests your applications", "low", "medium", "high"),
			document("scope", "Assets that a hunt includes and excludes"),
			document("suites", "Test suites, each with its own cadence"),
			document("vulnClasses", "Vulnerability classes to report, with the lowest severity of each"),
			document("rulesOfEngagement", "Rules that a hunt must follow"),
			document("ownershipProof", "Proof that you own the assets in scope"),
			writeOnly(boolean("roeAcknowledged", "Set to true to accept the rules of engagement for the current scope. A hunt does not start before that")),
		},
	}.section("bughunt", "Schedule, scope and rules of the bug hunter"),

	resource{
		path: "/admin/autofix/base-images/settings", method: http.MethodPut, revision: "expectedRevision", unsaved: "initial",
		carried: []string{"nullifyImagesEnabled", "policy"},
		fields: []Setting{
			boolean("nullifyImagesEnabled", "Use the hardened images of Nullify"),
			choice("policy", "When a fix moves to a hardened base image", "when_upgrade_not_enough", "always_prefer_hardened", "never"),
		},
	}.section("base-images", "Hardened base images in container fixes"),

	resource{
		path: "/admin/settings/ai-limits/defaults", method: http.MethodPut, object: "defaults",
		carried:  []string{"enabled", "enforcementMode", "softWarningPct", "allowedModels"},
		complete: keepUsageLimits,
		fields: []Setting{
			boolean("enabled", "Limit the AI usage of each person"),
			choice("enforcementMode", "Stop a person at the limit, or only warn", "hard_block", "soft_warn"),
			number("softWarningPct", "Percentage of the limit at which a person is warned"),
			list("allowedModels", "Models that people can use. Empty allows every model"),
		},
	}.section("ai-usage", "AI usage rules for each person"),

	resource{
		path: "/admin/settings/inference-region", method: http.MethodPut,
		fields: []Setting{choice("inferenceRegion", "Region in which AI models run", "global", "us")},
	}.section("ai-region", "Region in which AI models run"),

	resource{
		path: "/admin/access/preferences", method: http.MethodPut,
		carried: []string{"defaultInviteeRole", "teamScopedRoles"},
		fields: []Setting{
			choice("defaultInviteeRole", "Role of a new person", "builtin:admin", "builtin:editor", "builtin:viewer"),
			list("teamScopedRoles", "Roles that see the findings of their own teams only", "builtin:editor", "builtin:viewer"),
		},
	}.section("access", "Roles of new people and of teams"),

	resource{
		path: "/admin/service_accounts/policy", method: http.MethodPut, object: "policy",
		fields: []Setting{
			clearable(number("maxTokenLifetimeDays", "Longest lifetime of a new API token in days, 1 to 365. Empty removes the limit")),
			boolean("personalTokensEnabled", "Let people create personal API tokens"),
		},
	}.section("api-tokens", "Limits on new API tokens"),

	resource{
		path: "/admin/team-source-preferences", method: http.MethodPut, object: "preferences",
		carried: []string{"githubTeamsEnabled", "repositoryPropertyEnabled"},
		fields: []Setting{
			boolean("githubTeamsEnabled", "Read teams from GitHub teams"),
			boolean("repositoryPropertyEnabled", "Read teams from a repository property"),
		},
	}.section("team-sources", "Where Nullify reads your teams from"),
}

// keepUsageLimits makes a write of the AI usage rules keep the stored limits. A server that sends creditPricingAvailable
// keeps them itself when it gets false and no limit. An older one clears each limit that a write leaves out.
func keepUsageLimits(stored, body map[string]any) {
	if _, ok := stored["creditPricingAvailable"]; ok {
		body["creditPricingAvailable"] = false
		return
	}

	for _, name := range []string{"dailyLimitCents", "monthlyLimitCents", "dailyLimitMicrocredits", "monthlyLimitMicrocredits"} {
		if value := stored[name]; value != nil {
			body[name] = value
		}
	}
}
