.PHONY: build clean lint lint-go lint-docker fetch-agentwire fetch-spec fetch-deployed-spec fetch-agent-sessions-spec generate-api command-surface compat unit cov

# set the version as the latest commit sha if it's not already defined
ifndef VERSION
# check if there are code changes that aren't commited
# add a -tainted label to the end of the version if there are
ifneq ($(shell git status --porcelain), )
TAINT := -tainted
endif
VERSION := $(shell git rev-list -1 HEAD)$(TAINT)
endif

BUILD_LDFLAGS := -X 'github.com/nullify-platform/cli/internal/logger.Version=$(VERSION)'

all: build

build:
	CGO_ENABLED=0 GOWORK=off go build -ldflags "$(BUILD_LDFLAGS)" -o bin/cli ./cmd/cli

clean:
	rm -rf ./bin ./vendor Gopkg.lock coverage.*

format:
	gofmt -w ./...

lint: lint-go lint-docker

lint-go:
	docker build --quiet --target golangci-lint -t golangci-lint:latest .
	docker run --rm -v $(shell pwd):/app -w /app golangci-lint golangci-lint run ./...

lint-docker:
	docker build --quiet --target hadolint -t hadolint:latest .
	docker run --rm -v $(shell pwd):/app -w /app hadolint hadolint Dockerfile

# OpenAPI bundle sourcing. The spec is published in the (private) nullify
# monorepo; we pin a commit and vendor the bundle into spec/ so generation is
# reproducible and offline. To update: bump SPEC_REF, run `make fetch-spec`,
# `make generate-api` and `make command-surface`, and commit spec/ and the
# regenerated code. The spec-drift workflow does this on a schedule.
SPEC_REF ?= 2bf942367f5e33b103b4bab7ae77677e74834d99
SPEC_REPO ?= nullify-platform/nullify
SPEC_PATH_IN_REPO ?= public-docs/.gitbook/assets/api/nullify-openapi-bundle.yaml
SPEC_LOCAL ?= spec/nullify-openapi-bundle.yaml
# The package firewall's public routes are not in the published bundle yet
# (the bundle follows the services released to prod). Its own public spec is
# vendored from the same SPEC_REF and merged in; routes the bundle carries win.
PKGFIREWALL_SPEC_PATH_IN_REPO ?= pkgfirewall/api/openapi-public.yml
PKGFIREWALL_SPEC_LOCAL ?= spec/pkgfirewall-openapi-public.yaml
# Generation uses the checked-in agent session snapshot. Refresh it explicitly
# with make fetch-agent-sessions-spec AGENT_SESSIONS_SPEC_REF=<commit>.
AGENT_SESSIONS_SPEC_PATH_IN_REPO ?= manager/api/openapi-public.yml
# Keep the installation status and credit schemas until the published
# bundle includes the installation API.
INSTALLATION_SPEC_REF ?= 0294086e941bc72f4c71a5cdd630f1d2cba350da
SCAN_STATUS_SPEC_LOCAL ?= spec/scan-status.yaml
STATUS_SPEC_LOCAL ?= spec/assessment-status.yaml
LIMITS_SPEC_LOCAL ?= spec/credit-limits.yaml
LIMITS_SCHEMAS := EndpointsPersonalAIUsage,EndpointsAILimitDefaults,EndpointsPutAdminAILimitDefaultsInput,EndpointsPutAdminUserAILimitOverrideInput,EndpointsUserAILimitSummary,EndpointsUserAILimitsSelfStatusOutput,EndpointsUserAISpendBySource,ServiceUserAILimitEntry
STATUS_SCHEMA ?= EndpointsStartPentestScanFromApplicationOutput
AGENT_SESSIONS_SPEC_LOCAL ?= spec/agent-sessions-openapi-public.yaml
# These deployed routes are newer than the bundle pinned above. Keep the
# vendored agent session definitions until the public bundle catches up.
DEPLOYED_SPEC_REF ?= 534868358df11b7fa99017f8fb0ad8f67f23fd57
DEPLOYED_SPEC_LOCAL ?= spec/deployed-api-routes.yaml
DEPLOYED_SPEC_PATHS := --path /admin/search --path /manager/action-items/count \
	--path /manager/agent-hosts --path '/manager/agent-hosts/{hostId}' \
	--path '/sca/containers/findings/{findingId}/vulnerabilities'

# fetch-agentwire copies the agent link wire types shared with the Nullify
# service into internal/agentwire, with the same golden fixtures. The copy is
# verbatim: each Go file starts with AGENTWIRE_HEADER, which the source keeps
# too, and the target adds it to a source file that lacks it. Set
# AGENTWIRE_REF to the source commit and AGENTWIRE_PATH_IN_REPO to the
# folder of the wire types, then run `go test ./internal/agentwire`.
AGENTWIRE_REF ?= $(SPEC_REF)
AGENTWIRE_LOCAL ?= internal/agentwire
AGENTWIRE_HEADER := // Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

fetch-agentwire:
	@test -n "$(AGENTWIRE_REF)" || (echo "set AGENTWIRE_REF=<source commit>" && exit 1)
	@test -n "$(AGENTWIRE_PATH_IN_REPO)" || (echo "set AGENTWIRE_PATH_IN_REPO=<folder of the wire types in the source repository>" && exit 1)
	rm -rf $(AGENTWIRE_LOCAL) && mkdir -p $(AGENTWIRE_LOCAL)/testdata
ifneq ($(AGENTWIRE_SRC),)
	@for f in $$(git -C $(AGENTWIRE_SRC) ls-tree --name-only $(AGENTWIRE_REF) $(AGENTWIRE_PATH_IN_REPO)/ | sed 's|.*/||'); do \
		case $$f in testdata) continue ;; esac; \
		git -C $(AGENTWIRE_SRC) show $(AGENTWIRE_REF):$(AGENTWIRE_PATH_IN_REPO)/$$f > $(AGENTWIRE_LOCAL)/$$f; \
	done
	@for f in $$(git -C $(AGENTWIRE_SRC) ls-tree --name-only $(AGENTWIRE_REF) $(AGENTWIRE_PATH_IN_REPO)/testdata/ | sed 's|.*/||'); do \
		git -C $(AGENTWIRE_SRC) show $(AGENTWIRE_REF):$(AGENTWIRE_PATH_IN_REPO)/testdata/$$f > $(AGENTWIRE_LOCAL)/testdata/$$f; \
	done
else
	@for f in $$(gh api "repos/$(SPEC_REPO)/contents/$(AGENTWIRE_PATH_IN_REPO)?ref=$(AGENTWIRE_REF)" --jq '.[] | select(.type=="file") | .name'); do \
		gh api "repos/$(SPEC_REPO)/contents/$(AGENTWIRE_PATH_IN_REPO)/$$f?ref=$(AGENTWIRE_REF)" -H "Accept: application/vnd.github.raw" > $(AGENTWIRE_LOCAL)/$$f; \
	done
	@for f in $$(gh api "repos/$(SPEC_REPO)/contents/$(AGENTWIRE_PATH_IN_REPO)/testdata?ref=$(AGENTWIRE_REF)" --jq '.[] | select(.type=="file") | .name'); do \
		gh api "repos/$(SPEC_REPO)/contents/$(AGENTWIRE_PATH_IN_REPO)/testdata/$$f?ref=$(AGENTWIRE_REF)" -H "Accept: application/vnd.github.raw" > $(AGENTWIRE_LOCAL)/testdata/$$f; \
	done
endif
	@for f in $(AGENTWIRE_LOCAL)/*.go; do \
		if [ "$$(head -n 1 $$f)" != '$(AGENTWIRE_HEADER)' ]; then \
			{ printf '%s\n\n' '$(AGENTWIRE_HEADER)'; cat $$f; } > $$f.tmp && mv $$f.tmp $$f; \
		fi; \
	done
	gofmt -l $(AGENTWIRE_LOCAL)
	@echo "copied $(AGENTWIRE_LOCAL) at $(AGENTWIRE_REF)"

# fetch-spec downloads the pinned OpenAPI bundle from the monorepo. Requires
# GitHub auth (`gh auth login`) with access to the private monorepo.
fetch-spec: fetch-deployed-spec
	@mkdir -p $(dir $(SPEC_LOCAL))
	gh api "repos/$(SPEC_REPO)/contents/$(SPEC_PATH_IN_REPO)?ref=$(SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" > $(SPEC_LOCAL)
	@echo "fetched $(SPEC_LOCAL) from $(SPEC_REPO)@$(SPEC_REF)"
	gh api "repos/$(SPEC_REPO)/contents/$(PKGFIREWALL_SPEC_PATH_IN_REPO)?ref=$(SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" > $(PKGFIREWALL_SPEC_LOCAL)
	@echo "fetched $(PKGFIREWALL_SPEC_LOCAL) from $(SPEC_REPO)@$(SPEC_REF)"

fetch-agent-sessions-spec:
	@printf '%s\n' "$(AGENT_SESSIONS_SPEC_REF)" | grep -Eq '^[0-9a-fA-F]{40}$$' || { echo "set AGENT_SESSIONS_SPEC_REF to a full commit SHA" >&2; exit 1; }
	@download=$$(mktemp "$(AGENT_SESSIONS_SPEC_LOCAL).download.XXXXXX") && \
	trap 'rm -f -- "$$download" "$${subset:-}"' EXIT && \
	subset=$$(mktemp "$(AGENT_SESSIONS_SPEC_LOCAL).subset.XXXXXX") && \
	gh api "repos/$(SPEC_REPO)/contents/$(AGENT_SESSIONS_SPEC_PATH_IN_REPO)?ref=$(AGENT_SESSIONS_SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" > "$$download" && \
	env -u GH_TOKEN -u GITHUB_TOKEN go run ./scripts/specsubset --prefix /manager/agent-sessions < "$$download" > "$$subset" && \
	chmod 644 "$$subset" && mv -- "$$subset" "$(AGENT_SESSIONS_SPEC_LOCAL)"
	@echo "fetched $(AGENT_SESSIONS_SPEC_LOCAL) from $(SPEC_REPO)@$(AGENT_SESSIONS_SPEC_REF)"

fetch-deployed-spec:
	@download=$$(mktemp "$(DEPLOYED_SPEC_LOCAL).download.XXXXXX") && \
	trap 'rm -f -- "$$download" "$${subset:-}"' EXIT && \
	subset=$$(mktemp "$(DEPLOYED_SPEC_LOCAL).subset.XXXXXX") && \
	gh api "repos/$(SPEC_REPO)/contents/$(SPEC_PATH_IN_REPO)?ref=$(DEPLOYED_SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" > "$$download" && \
	env -u GH_TOKEN -u GITHUB_TOKEN go run ./scripts/specsubset $(DEPLOYED_SPEC_PATHS) < "$$download" > "$$subset" && \
	chmod 644 "$$subset" && mv -- "$$subset" "$(DEPLOYED_SPEC_LOCAL)"
	@echo "fetched $(DEPLOYED_SPEC_LOCAL) from $(SPEC_REPO)@$(DEPLOYED_SPEC_REF)"

	gh api "repos/$(SPEC_REPO)/contents/dast/api/openapi-public.yml?ref=$(INSTALLATION_SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" | env -u GH_TOKEN -u GITHUB_TOKEN go run ./scripts/specsubset --schema $(STATUS_SCHEMA) > $(STATUS_SPEC_LOCAL)

	gh api "repos/$(SPEC_REPO)/contents/orchestrator/api/openapi-public.yml?ref=$(INSTALLATION_SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" | env -u GH_TOKEN -u GITHUB_TOKEN go run ./scripts/specsubset --schema EndpointsStartRepositoryScanOutput > $(SCAN_STATUS_SPEC_LOCAL)

	gh api "repos/$(SPEC_REPO)/contents/admin/api/openapi-public.yml?ref=$(INSTALLATION_SPEC_REF)" \
		-H "Accept: application/vnd.github.raw" | env -u GH_TOKEN -u GITHUB_TOKEN go run ./scripts/specsubset --schema $(LIMITS_SCHEMAS) > $(LIMITS_SPEC_LOCAL)

generate-api:
	go run ./scripts/generate --spec $(SPEC_LOCAL) --extra-spec $(PKGFIREWALL_SPEC_LOCAL) \
		--extra-spec $(AGENT_SESSIONS_SPEC_LOCAL) --extra-spec $(STATUS_SPEC_LOCAL) --extra-spec $(SCAN_STATUS_SPEC_LOCAL) \
		--extra-spec $(LIMITS_SPEC_LOCAL) --extra-spec $(DEPLOYED_SPEC_LOCAL) --output internal/api --cmd-output internal/commands

# command-surface checks the command tree against spec/command-surface.tsv and the
# MCP tools against spec/mcp-tools.tsv, and rewrites both snapshots. It fails on a
# command, flag or tool that disappeared unless internal/commands/surface_decisions.go
# or mcp.Decisions records the decision. A tool that changes its annotation or
# tool sets needs a decision too.
command-surface:
	go run ./scripts/commandsurface --write

# compat runs every read-only command and MCP tool of bin/cli against the
# instance in NULLIFY_HOST, as NULLIFY_TOKEN, and prints a JSON report. It never
# sends a write to the instance. Pass COMPAT_FLAGS, for example --bin <release
# binary>, or --spec <bundle> to check every API command route against the
# bundle and write request shapes on a local server, or --mcp-url <URL> to also
# check a hosted MCP server, as NULLIFY_MCP_TOKEN. Add --mcp-bridge to check
# that server through the binary's relay ('mcp serve --remote') too.
compat: build
	go run ./scripts/compat $(COMPAT_FLAGS)

unit:
	go test -v -skip TestIntegration ./...

cov:
	-go test -coverpkg=./... -coverprofile=coverage.txt -covermode count ./...
	-gocover-cobertura < coverage.txt > coverage.xml
	-go tool cover -html=coverage.txt -o coverage.html
	-go tool cover -func=coverage.txt
