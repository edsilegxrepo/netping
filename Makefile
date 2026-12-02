# ==================================================
# Build, Quality & Test Orchestration (delegated to build_go.sh)
# ==================================================

BUILD_GO    := ../../private/devops/build_tasks/build_go.sh
BUILD_FLAGS ?=

# Test customization overrides (e.g. make test-e2e TEST_RUN=TestLive_Kerberos TEST_FLAGS=-v)
TEST_PKGS   ?= ./...
TEST_RUN    ?=
TEST_FLAGS  ?=
UI_FLAGS    ?=

GO_TEST_RUN  = $(if $(TEST_RUN),-run "$(TEST_RUN)",)
GO_TEST_ARGS = -count=1 $(GO_TEST_RUN) $(TEST_FLAGS)

ifeq ($(OS),Windows_NT)
	SHELL := bash
else
	SHELL := /bin/bash
endif

.PHONY: all build release verify clean lint update check \
        test test-cover test-coverage test-unit test-short test-bench test-e2e test-ui test-all \
        help help-build

all: build

# Compile binary for current platform (reads build.json)
build:
	@bash $(BUILD_GO) --compile-only $(BUILD_FLAGS)

# Full audit, Windows + Linux builds, archives/RPM/DEB, checksums, and package verification
release:
	@bash $(BUILD_GO) --all-platform --all-pkg --verify-pkg $(BUILD_FLAGS)

# Verify built distribution packages and checksums
verify:
	@bash $(BUILD_GO) --verify-pkg $(BUILD_FLAGS)

# Clean module build/package outputs and local test/coverage artifacts
clean:
	@bash $(BUILD_GO) --clean $(BUILD_FLAGS)
	@rm -rf bin/ test-results/ playwright-report/ coverage.out coverage.html

# Run go mod tidy, gofumpt, go vet, golangci-lint, govulncheck, and gosec
lint:
	@bash $(BUILD_GO) --lint-only $(BUILD_FLAGS)

# Update Go modules and run full quality audit
update:
	@bash $(BUILD_GO) --lint-only --update-modules $(BUILD_FLAGS)

# Run full lint/security audit and default tests
check: lint test

test: test-unit

# Run Go test suite with coverage via build_go.sh
test-cover:
	@bash $(BUILD_GO) --testsuite $(BUILD_FLAGS)

# Generate coverage.out summary and coverage.html report
test-coverage:
	@echo "[+] Generating Go coverage profile and HTML report"
	@go test -coverprofile=coverage.out $(GO_TEST_ARGS) $(TEST_PKGS)
	@go tool cover -func=coverage.out | tail -n 1
	@go tool cover -html=coverage.out -o coverage.html

# Run unit and offline E2E tests with race detector
test-unit:
	@echo "[+] Running unit and offline E2E tests with race detector"
	@CGO_ENABLED=1 go test -race $(GO_TEST_ARGS) $(TEST_PKGS)

# Run fast Go tests in short mode without race detector
test-short:
	@echo "[+] Running fast Go unit tests (-short)"
	@CGO_ENABLED=0 go test -short $(GO_TEST_ARGS) $(TEST_PKGS)

# Run Go benchmarks with allocation metrics
test-bench:
	@echo "[+] Running Go benchmarks"
	@CGO_ENABLED=0 go test -run=^$$ -bench=$(if $(TEST_RUN),$(TEST_RUN),.) -benchmem $(TEST_FLAGS) $(TEST_PKGS)

# Run live integration E2E tests with race detector (-tags=integration)
test-e2e:
	@echo "[+] Running live integration tests with race detector"
	@CGO_ENABLED=1 go test -tags=integration -race $(GO_TEST_ARGS) ./tests/integration

# Run Playwright Web UI E2E suite
test-ui:
	@echo "[+] Running Playwright Web UI E2E suite"
	@cd tests/e2e/playwright && node ./node_modules/@playwright/test/cli.js test $(UI_FLAGS)

test-all: lint test-unit test-ui test-e2e

help:
	@printf "Build & Quality Targets (via build_go.sh):\n"
	@printf "  make build          Compile binary for current OS (BUILD_FLAGS= for extras)\n"
	@printf "  make release        Lint, build Windows + Linux, package ZIP/TAR/DEB/RPM, verify\n"
	@printf "  make verify         Verify built distribution packages and SHA256 checksums\n"
	@printf "  make lint           Run go mod tidy, gofumpt, go vet, golangci-lint, govulncheck, gosec\n"
	@printf "  make update         Update Go modules and run full quality audit\n"
	@printf "  make clean          Clean module build/package outputs and local test artifacts\n"
	@printf "  make check          Run lint + default test suite\n"
	@printf "  make help-build     Show full build_go.sh CLI reference\n\n"
	@printf "Test Targets (overrides: TEST_PKGS=./... TEST_RUN= TEST_FLAGS= UI_FLAGS=):\n"
	@printf "  make test           Alias for test-unit\n"
	@printf "  make test-unit      Run unit/offline tests with -race (CGO_ENABLED=1)\n"
	@printf "  make test-short     Run fast unit tests with -short (CGO_ENABLED=0)\n"
	@printf "  make test-cover     Run build_go.sh --testsuite (go test -v -cover ./...)\n"
	@printf "  make test-coverage  Generate coverage.out and coverage.html\n"
	@printf "  make test-bench     Run Go benchmarks with -benchmem\n"
	@printf "  make test-e2e       Run live integration tests (-tags=integration -race)\n"
	@printf "  make test-ui        Run Playwright Web UI E2E suite\n"
	@printf "  make test-all       Run lint, test-unit, test-ui, and test-e2e\n"

help-build:
	@bash $(BUILD_GO) --help
