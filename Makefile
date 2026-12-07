# APPLEWORM — Apple Vulnerability Hunting System (runner-native)
# The live system is the Node runner (runner/hunt-orchestrator.mjs) + Overseer
# (runner/overseer.mjs), driven by launchd on the M2, with a thin Go memory/tooling
# spine (cmd/appleworm-mem, appleworm-fuzz, appleworm-verify) and the Slack bot (cmd/slackbot).
# The Temporal daemon was retired; there is no appleworm-daemon target.

BUILD_DIR=bin
GO_BINS=appleworm-mem appleworm-fuzz appleworm-verify slackbot
# Go package set = the module's TRACKED source roots, derived from git.
# The hand-maintained scratch denylist this replaced ('go list -e ./... | grep -v
# /work/blast-radius-quarantine | grep -v /hunts/0day-hunt/') had to name every scratch
# tree by hand, so any new one broke the gate. An unreadable .kext under gitignored
# work/ made 'go list -e ./...' emit the literal './...' pattern alongside the packages;
# the denylist did not match it, 'go test' re-walked the quarantine tree, and the whole
# verify gate went RED regardless of the source being fine. Roots are derived, never
# listed: untracked scratch is excluded by construction and a new tracked source tree is
# picked up the moment it is committed.
GO_SRC_ROOTS=$(shell git ls-files '*.go' 2>/dev/null | awk -F/ 'NF>1{print "./" $$1 "/..."}' | sort -u)
GO_PACKAGES=$(shell go list -e $(GO_SRC_ROOTS) 2>/dev/null)
LDFLAGS=-ldflags "-w -s -X main.version=$(shell git describe --tags --always --dirty) -X main.buildDate=$(shell date -u '+%Y-%m-%d_%H:%M:%S')"
STRICT_LINT ?= 0

GREEN=\033[0;32m
YELLOW=\033[0;33m
RED=\033[0;31m
NC=\033[0m

.PHONY: help build test test-short glue run overseer deploy deploy-stage deploy-verify health health-strict canary iterate clean lint verify format update status version

## help: Show this help
help:
	@echo "APPLEWORM — runner-native"
	@echo "  make build      # build the Go spine (appleworm-mem, appleworm-fuzz, appleworm-verify, slackbot)"
	@echo "  make glue       # run the fast APPLEWORM control-plane glue regression bundle"
	@echo "  make run        # run the hunter (node runner/hunt-orchestrator.mjs)"
	@echo "  make overseer   # run the overseer once (node runner/overseer.mjs)"
	@echo " make deploy # install launchd artifacts for the current root"
	@echo " make deploy-stage # render launchd artifacts without installing"
	@echo " make deploy-verify # deploy to remote when configured, then run strict health check"
	@echo " make health # run self-audit health check"
	@echo " make health-strict # run strict self-audit and fail on CRIT"
	@echo " make canary # syntax/smoke check and verify post-restart health"
	@echo " make iterate # run health then canary"
	@sed -n 's/^##//p' $(MAKEFILE_LIST) | column -t -s ':' | sed -e 's/^/ /'

## build: Build the Go spine binaries into bin/
build:
	@echo "${YELLOW}Building APPLEWORM Go spine...${NC}"
	@mkdir -p $(BUILD_DIR)
	@for b in $(GO_BINS); do \
		echo "  $$b"; \
		go build $(LDFLAGS) -o $(BUILD_DIR)/$$b ./cmd/$$b || exit 1; \
	done
	@echo "  appleworm-slackbot"
	@go build $(LDFLAGS) -o $(BUILD_DIR)/appleworm-slackbot ./cmd/slackbot
	@echo "${GREEN}✓ Built: $(GO_BINS) appleworm-slackbot${NC}"

## test: Run all Go tests (exclude runtime scratch dirs that may contain mixed-package test artifacts)
test:
	@echo "${YELLOW}Running tests...${NC}"
	@go test $(GO_PACKAGES)
	@echo "${GREEN}✓ tests passed${NC}"

## test-short: Run Go tests without race (exclude runtime scratch dirs)
test-short:
	@go test $(GO_PACKAGES) -short

## glue: Run the fast cross-seam control-plane regression bundle
glue:
	@bash scripts/test-control-plane-glue.sh

## run: Run the autonomous hunter (the live loop)
run: build
	@echo "${GREEN}Starting APPLEWORM hunter (runner/hunt-orchestrator.mjs)...${NC}"
	@node runner/hunt-orchestrator.mjs

## overseer: Run one Overseer pass (evolve + audit + CVE/usage/stale digests)
overseer: build
	@echo "${GREEN}Running APPLEWORM Overseer pass...${NC}"
	@node runner/overseer.mjs

## clean: Remove build artifacts
clean:
	@rm -rf $(BUILD_DIR)
	@rm -f /tmp/appleworm-*
	@echo "${GREEN}✓ clean${NC}"

## lint: go vet by default; set STRICT_LINT=1 to also run golangci-lint
lint:
	@if [ "$(STRICT_LINT)" = "1" ] && command -v golangci-lint >/dev/null 2>&1; then golangci-lint run; fi
	@go vet $(GO_PACKAGES)

## verify: Full local verification gate
verify: test lint build
	@node --check runner/hunt-orchestrator.mjs
	@node --check runner/overseer.mjs
	@node --check runner/hunt-codex.mjs
	@node --check runner/hunt.mjs
	@# Run EVERY runner test, not a hand-maintained list. The list this replaced named 14 of the
	@# 59 tests that exist, so 45 were absent from the documented gate and drifted silently — that
	@# is how a refill-loop change (46dac94e) broke test-deploy-drain-lease without the gate noticing.
	@for t in runner/test-*.mjs runner/*.test.mjs; do \
		[ -e "$$t" ] || continue; \
		node "$$t" >/dev/null || { echo "${RED}FAIL $$t${NC}"; node "$$t"; exit 1; }; \
	done
	@echo "  runner tests: $$(ls runner/test-*.mjs runner/*.test.mjs 2>/dev/null | wc -l | tr -d ' ') passed"
	@# APPLEWORM_SCRIPT_TEST_DISCOVERY_BEGIN
	@# Auto-discover like the runner tests above. The hand-maintained list this replaced named
	@# 2 of the 23 scripts/test-*.sh that exist, so 21 shell guards -- every tart-base-refresh
	@# guard included -- sat outside the gate and could regress silently. Dispatch on each
	@# test's own shebang: several are zsh and fail under bash, and exec bits are inconsistent.
	@for t in scripts/test-*.sh; do \
		[ -e "$$t" ] || continue; \
		sh="$$(sed -n '1s|^#!\(.*\)$$|\1|p' "$$t")"; \
		[ -n "$$sh" ] || sh=/bin/bash; \
		$$sh "$$t" >/dev/null || { echo "${RED}FAIL $$t${NC}"; $$sh "$$t"; exit 1; }; \
	done
	@echo "  script tests: $$(ls scripts/test-*.sh 2>/dev/null | wc -l | tr -d ' ') passed"
	@# APPLEWORM_SCRIPT_TEST_DISCOVERY_END
	@# APPLEWORM_PYTHON_TEST_DISCOVERY_BEGIN
	@# Auto-discover like the runner and shell tests above. The hand-maintained line this replaced
	@# named 1 of the 12 scripts/test_*.py that exist, so 11 python guards -- test_self_audit,
	@# test_enforce_needs_diff_timeout, test_method_rotate, test_variant_cache_maintenance included --
	@# sat outside the documented gate and could regress silently while `py_compile` below still
	@# passed, because compiling a test file never executes its assertions.
	@for t in scripts/test_*.py scripts/test-*.py; do \
		[ -e "$$t" ] || continue; \
		python3 "$$t" >/dev/null 2>&1 || { echo "${RED}FAIL $$t${NC}"; python3 "$$t"; exit 1; }; \
	done
	@echo "  python tests: $$(ls scripts/test_*.py scripts/test-*.py 2>/dev/null | wc -l | tr -d ' ') passed"
	@# APPLEWORM_PYTHON_TEST_DISCOVERY_END
	@zsh -n scripts/run-afl-frida-parser.sh
	@python3 -m py_compile dataops.py
	@find scripts cmd internal runner -name '*.py' -type f -print0 | xargs -0 -r python3 -m py_compile
	@find scripts -name 'com.appleworm.*.plist' -type f -print0 | xargs -0 -r plutil -lint >/dev/null
	@rm -rf __pycache__
	@find scripts cmd internal runner -type d -name __pycache__ -prune -exec rm -rf {} +
	@./bin/appleworm-mem doctor
	@echo "${GREEN}✓ verify passed${NC}"

## format: gofmt
format:
	@go fmt $(GO_PACKAGES)

## update: tidy + download modules
update:
	@go mod tidy && go mod download
	@echo "${GREEN}✓ deps updated${NC}"

## status: Show build + tooling status
status:
	@echo "APPLEWORM status (runner-native)"
	@for b in $(GO_BINS); do echo "  $$b: $$(test -x $(BUILD_DIR)/$$b && echo built || echo 'not built')"; done
	@echo "  node: $$(command -v node >/dev/null && node --version || echo missing)"
	@echo "  ipsw: $$(command -v ipsw >/dev/null && echo present || echo missing)"

## health: Run APPLEWORM self-audit health check
health:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/self_audit.py && python3 scripts/print-self-audit-summary.py "$(CURDIR)" 12

## health-strict: Run strict self-audit health check
health-strict:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/self_audit.py --strict; rc=$$?; python3 scripts/print-self-audit-summary.py "$(CURDIR)" 12; exit $$rc

## canary: Syntax/smoke check, restart the live loops, and verify health
canary:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/canary-restart.sh

## iterate: Run health then canary
iterate:
	@$(MAKE) health && $(MAKE) canary

## deploy-stage: Render launchd artifacts for the current root without installing
deploy-stage:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/deploy-launchd.sh --stage-only "$(CURDIR)"

## deploy-verify: Deploy launchd artifacts when configured and run strict health check
deploy-verify:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/deploy-verify.sh "$(CURDIR)" "$${APPLEWORM_DEPLOY_REMOTE:-}"

## deploy: Install launchd artifacts for the current root (or APPLEWORM_DEPLOY_REMOTE)
deploy:
	@APPLEWORM_ROOT="$(CURDIR)" scripts/deploy-launchd.sh "$(CURDIR)" "$${APPLEWORM_DEPLOY_REMOTE:-}"

## version: Show version info
version:
	@echo "APPLEWORM $(shell git describe --tags --always --dirty)"
	@echo "Commit: $(shell git rev-parse --short HEAD)"
