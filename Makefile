UV := uv
RESOLVER ?=
PROFILE ?= default
EXPERIMENT ?= delegation-cost
TARGET_MODE ?= isolated-sink
PLAN ?=
PAIR_ID ?=
EVIDENCE ?=
OUTPUT ?=
ANALYSES ?=
RESOLVER_ARGS := $(if $(RESOLVER),--resolver $(RESOLVER),)

.PHONY: help setup check lint test build graph lab-prepare lab-smoke lab-audit-loopback lab-verify-delegation plan experiment-preflight experiment-exercise experiment-client-check experiment-quiescence-check experiment-runtime-check experiment-calibrate experiment-dnssec-check experiment-analyze

help: ## Show available commands
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: experiment-protocol
experiment-protocol: ## Bind candidate study recipes to capacity evidence; ANALYSES is a path list
	$(UV) run --locked dns-lab experiment protocol $(foreach analysis,$(ANALYSES),--analysis "$(analysis)") $(if $(OUTPUT),--output "$(OUTPUT)",)

setup: ## Install the locked development environment
	$(UV) sync --locked

check: ## Validate project configuration without starting containers
	$(UV) run --locked dns-lab config validate

lint: ## Check Python lint and formatting
	$(UV) run --locked ruff check src tests scripts
	$(UV) run --locked ruff format --check src tests scripts

test: ## Run unit tests without Docker or experiment traffic
	$(UV) run --locked pytest -q

build: ## Build wheel and source distribution into ignored local storage
	$(UV) build --out-dir .tmp/dist

graph: ## Refresh the local project graph without semantic LLM labeling
	graphify update . --no-cluster
	graphify cluster-only . --no-label

plan: ## Print a draft paired experiment schedule without running workloads
	@$(UV) run --locked dns-lab experiment plan --experiment $(EXPERIMENT)

experiment-preflight: ## Prepare one pair without load; requires PLAN and PAIR_ID
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment preflight --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-exercise: ## Execute a bounded pilot pair; requires PLAN and PAIR_ID
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment exercise --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-client-check: ## Validate client answers/timing without resources; requires PLAN and PAIR_ID
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment client-check --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-analyze: ## Analyze one archived bounded pair without Docker; requires EVIDENCE
	@test -n "$(EVIDENCE)" || { echo 'Set EVIDENCE=<raw-pair-directory>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment analyze --evidence "$(EVIDENCE)" $(if $(OUTPUT),--output "$(OUTPUT)",)

experiment-quiescence-check: ## Check native/socket/packet idle after a resource-enabled bounded pair
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment quiescence-check --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-runtime-check: ## Audit native task masks during instrumented six-second streams
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment runtime-check --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-calibrate: ## Execute one explicit rate-ladder pilot pair with raw resource evidence
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment calibrate --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

experiment-dnssec-check: ## Check signed owned-root positive/bogus/cache controls without load
	@test -n "$(PLAN)" -a -n "$(PAIR_ID)" || { echo 'Set PLAN=<json> and PAIR_ID=<pair-id>' >&2; exit 2; }
	$(UV) run --locked dns-lab experiment dnssec-check --plan "$(PLAN)" --pair-id "$(PAIR_ID)"

lab-prepare: ## Fetch pinned lab artifacts; optionally select RESOLVER (see CLI --help)
	$(UV) run --locked dns-lab lab prepare $(RESOLVER_ARGS)

lab-smoke: ## Check benign DNS and cleanup; optionally set RESOLVER and PROFILE
	$(UV) run --locked dns-lab lab smoke $(RESOLVER_ARGS) --profile $(PROFILE)

lab-audit-loopback: ## Inspect resolver-local sockets and four bounded no-RD probes
	$(UV) run --locked dns-lab lab audit-loopback $(RESOLVER_ARGS)

lab-verify-delegation: ## Verify a bounded single-referral path; select RESOLVER and TARGET_MODE
	$(UV) run --locked dns-lab lab verify-delegation $(RESOLVER_ARGS) --target-mode $(TARGET_MODE)
