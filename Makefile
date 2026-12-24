APP_NAME := aws-oidc-warden
BUILD_DIR := build
VERSION := $(shell git describe --tags 2>/dev/null || echo "v0.0.0")
BUILD_DATE := $(shell date +%Y-%m-%dT%H:%M:%S%z)
BUILD_COMMIT := $(shell git rev-parse HEAD 2>/dev/null || echo "unknown")

# Go build options
GOOS ?= linux
GOARCH ?= arm64
GO_BUILD_FLAGS := -trimpath -ldflags="-s -w \
	-X github.com/boogy/aws-oidc-warden/internal/version.Version=$(VERSION) \
	-X github.com/boogy/aws-oidc-warden/internal/version.Commit=$(BUILD_COMMIT) \
	-X github.com/boogy/aws-oidc-warden/internal/version.Date=$(BUILD_DATE)" \
	-tags=lambda.norpc # Use lambda.norpc tag to avoid using RPC in Lambda functions

# Ko configuration
GITHUB_USER ?= $(shell git config user.name)
KO_DOCKER_REPO ?= ghcr.io/$(GITHUB_USER)/$(APP_NAME)

# -----------------------------------------------------------------------------
# Development targets
# -----------------------------------------------------------------------------

.PHONY: all
all: build-local

.PHONY: build
build: build-apigateway

.PHONY: build-local
build-local:
	@echo "Building local development binary..."
	@mkdir -p $(BUILD_DIR)
	@go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/$(APP_NAME)-local ./cmd/local

.PHONY: build-idp-export
build-idp-export:
	@mkdir -p $(BUILD_DIR)
	@go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/idp-export ./cmd/idp-export

.PHONY: build-validate
build-validate:
	@mkdir -p $(BUILD_DIR)
	@go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/validate ./cmd/validate

.PHONY: build-lambda
build-lambda: build-apigateway build-apigatewayv2 build-alb build-lambdaurl

.PHONY: build-all
build-all: build-local build-lambda

.PHONY: build-apigateway
build-apigateway:
	@echo "Building API Gateway Lambda binary..."
	@mkdir -p $(BUILD_DIR)
	@GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/bootstrap-apigateway ./cmd/apigateway

.PHONY: build-apigatewayv2
build-apigatewayv2:
	@echo "Building API Gateway v2 Lambda binary..."
	@mkdir -p $(BUILD_DIR)
	@GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/bootstrap-apigatewayv2 ./cmd/apigatewayv2

.PHONY: build-alb
build-alb:
	@echo "Building ALB Lambda binary..."
	@mkdir -p $(BUILD_DIR)
	@GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/bootstrap-alb ./cmd/alb

.PHONY: build-lambdaurl
build-lambdaurl:
	@echo "Building Lambda URL binary..."
	@mkdir -p $(BUILD_DIR)
	@GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/bootstrap-lambdaurl ./cmd/lambdaurl

.PHONY: run
run: build-local
	@echo "Running local development server..."
	@$(BUILD_DIR)/$(APP_NAME)-local --port=8080 --log-level=debug --config=./docs/examples/example-config.yaml

.PHONY: clean
clean:
	@echo "Cleaning up..."
	@rm -rf $(BUILD_DIR) site coverage.out coverage.html

# -----------------------------------------------------------------------------
# Documentation site (Zensical, published to GitHub Pages)
# -----------------------------------------------------------------------------

ZENSICAL := uv run --frozen --only-group docs zensical
DOCS_PORT ?= 8000
PAGES_PATH := $(APP_NAME)

.PHONY: docs-serve
docs-serve:
	@$(ZENSICAL) serve --open -a 127.0.0.1:$(DOCS_PORT)

.PHONY: docs-build
docs-build:
	@$(ZENSICAL) build --strict --clean

# Serves the strict build under /$(PAGES_PATH)/, the path GitHub Pages uses.
.PHONY: docs-preview
docs-preview: docs-build
	@rm -rf $(BUILD_DIR)/pages && mkdir -p $(BUILD_DIR)/pages
	@ln -s ../../site $(BUILD_DIR)/pages/$(PAGES_PATH)
	@echo "Preview: http://127.0.0.1:$(DOCS_PORT)/$(PAGES_PATH)/"
	@uv run --no-project python -m http.server $(DOCS_PORT) --bind 127.0.0.1 --directory $(BUILD_DIR)/pages

# -----------------------------------------------------------------------------
# Code quality targets
# -----------------------------------------------------------------------------

.PHONY: fmt
fmt:
	@echo "Formatting code..."
	@go fix ./...
	@go fmt ./...

.PHONY: lint
lint:
	@echo "Running linter..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run ./...

# goreleaser v2.20.7, the version release.yml uses
GORELEASER_SHA := e30a3e02f04f0ee596546ab8b78932ee714721b7
# ko v0.19.2, the version release.yml uses
KO_SHA := c37b7fe032cd28f27caaf0df0a1e74d7294e2588

.PHONY: vuln
vuln:
	@echo "Running govulncheck..."
	@command -v govulncheck >/dev/null 2>&1 || go install golang.org/x/vuln/cmd/govulncheck@latest
	@govulncheck ./...

.PHONY: lint-no-tests
lint-no-tests:
	@echo "Running linter (excluding test files)..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run --no-config --tests=false ./...

.PHONY: lint-fast
lint-fast:
	@echo "Running fast linter (excluding test files and some checks)..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run --no-config --tests=false --fast-only ./...

.PHONY: lint-specific
lint-specific:
	@echo "Running specific linters (excluding test files)..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run --no-config --tests=false --enable-only=errcheck,govet,ineffassign,staticcheck,unused ./...

.PHONY: lint-security
lint-security:
	@echo "Running security-focused linters..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run --no-config --enable-only=gosec ./...

.PHONY: lint-all
lint-all:
	@echo "Running comprehensive linting (excluding test files)..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo >&2 "golangci-lint not installed"; exit 1; }
	@golangci-lint run --no-config --tests=false --enable-only=bodyclose,errcheck,govet,ineffassign,misspell,staticcheck,unused ./...

.PHONY: check
check: fmt lint vuln test
	@echo "All checks passed!"

# -----------------------------------------------------------------------------
# Test targets
# -----------------------------------------------------------------------------

.PHONY: test
test:
	@echo "Running tests..."
	@go test -race ./...

.PHONY: test-verbose
test-verbose:
	@echo "Running tests with verbose output..."
	@go test -race -v ./...

.PHONY: test-coverage
test-coverage:
	@echo "Running tests with coverage..."
	@go test -coverprofile=coverage.out ./...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

FUZZTIME ?= 30s

.PHONY: fuzz
fuzz:
	@pkgs=$$(go list ./...) || exit 1; \
	for pkg in $$pkgs; do \
		tests=$$(go test -list '^Fuzz' $$pkg) || exit 1; \
		for t in $$(echo "$$tests" | grep '^Fuzz'); do \
			echo "Fuzzing $$pkg $$t for $(FUZZTIME)..."; \
			go test $$pkg -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) || exit 1; \
		done; \
	done

# -----------------------------------------------------------------------------
# Container build targets
# -----------------------------------------------------------------------------

.PHONY: ko-build
ko-build: verify-ko
	@echo "Building container images with ko locally..."
	@# Local override: pin a flat tag so the build never depends on git tag state.
	@KO_DOCKER_REPO=ko.local ko build ./cmd/apigateway ./cmd/apigatewayv2 ./cmd/alb ./cmd/lambdaurl --tags=$(VERSION),latest

.PHONY: ko-publish
ko-publish: verify-ko
	@echo "$(KO_DOCKER_REPO)" | LC_ALL=C grep -qE '^[a-z0-9._:-]+(/[a-z0-9._-]+)*$$' || { \
		echo >&2 "ko-publish: invalid KO_DOCKER_REPO; set GITHUB_USER to your lowercase GitHub owner"; exit 1; }
	@echo "Publishing container images to $(KO_DOCKER_REPO)..."
	@# ko has no config-file tag scheme; --tags must be passed per module (a
	@# bare multi-importpath publish would collide all modules onto one image).
	@# The release workflow alone moves latest, after its scan.
	@test -z "$$(git status --porcelain)" || { echo >&2 "ko-publish: commit or remove local changes first"; exit 1; }
	@KO_DOCKER_REPO=$(KO_DOCKER_REPO) ko publish ./cmd/apigateway --bare --tags=apigateway-$(VERSION),$(VERSION)
	@KO_DOCKER_REPO=$(KO_DOCKER_REPO) ko publish ./cmd/apigatewayv2 --bare --tags=apigatewayv2-$(VERSION)
	@KO_DOCKER_REPO=$(KO_DOCKER_REPO) ko publish ./cmd/alb --bare --tags=alb-$(VERSION)
	@KO_DOCKER_REPO=$(KO_DOCKER_REPO) ko publish ./cmd/lambdaurl --bare --tags=lambdaurl-$(VERSION)

.PHONY: ko-publish-all
ko-publish-all: ko-publish

# -----------------------------------------------------------------------------
# Release targets
# -----------------------------------------------------------------------------

.PHONY: release
release:
	@echo "Creating release with GoReleaser..."
	@command -v goreleaser >/dev/null 2>&1 || { \
		echo "goreleaser not installed. Installing..."; \
		go install github.com/goreleaser/goreleaser/v2@$(GORELEASER_SHA); \
	}
	@goreleaser release --clean
	@echo "Draft created; publish it with: gh release edit <tag> --draft=false --latest=<true only for the highest version, else false>"

.PHONY: release-snapshot
release-snapshot:
	@echo "Creating snapshot release with GoReleaser..."
	@command -v goreleaser >/dev/null 2>&1 || { \
		echo "goreleaser not installed. Installing..."; \
		go install github.com/goreleaser/goreleaser/v2@$(GORELEASER_SHA); \
	}
	@goreleaser release --snapshot --clean

# -----------------------------------------------------------------------------
# Utility targets
# -----------------------------------------------------------------------------

.PHONY: verify-ko
verify-ko:
	@command -v ko >/dev/null 2>&1 || { \
		echo "ko not installed. Installing..."; \
		go install github.com/google/ko@$(KO_SHA); \
	}

.PHONY: help
help:
	@echo "AWS OIDC Warden - Makefile Commands:"
	@echo ""
	@echo "Development:"
	@echo "  make build-local          Build local development binary"
	@echo "  make build-lambda         Build all Lambda binaries"
	@echo "  make build-all            Build all binaries (local + lambda)"
	@echo "  make build-apigateway     Build API Gateway Lambda binary"
	@echo "  make build-apigatewayv2   Build API Gateway v2 Lambda binary"
	@echo "  make build-alb            Build ALB Lambda binary"
	@echo "  make build-lambdaurl      Build Lambda URL binary"
	@echo "  make run                  Run local development server"
	@echo "  make clean                Remove build artifacts"
	@echo ""
	@echo "Code quality:"
	@echo "  make fmt                  Format code"
	@echo "  make lint                 Run linter (includes test files)"
	@echo "  make lint-no-tests        Run linter (excludes test files)"
	@echo "  make lint-fast            Run fast linter (excludes test files)"
	@echo "  make lint-specific        Run specific linters (errcheck, gosimple, etc.)"
	@echo "  make lint-security        Run security-focused linters (gosec)"
	@echo "  make lint-all             Run comprehensive linting (excludes test files)"
	@echo "  make check                Run all quality checks and tests"
	@echo ""
	@echo "Testing:"
	@echo "  make test                 Run tests"
	@echo "  make test-verbose         Run tests with verbose output"
	@echo "  make test-coverage        Run tests with coverage report"
	@echo ""
	@echo "Container builds:"
	@echo "  make ko-build             Build container images locally"
	@echo "  make ko-publish           Publish container images"
	@echo "  make ko-publish-all       Publish all container images (alias for ko-publish)"
	@echo ""
	@echo "Release:"
	@echo "  make release              Create release with GoReleaser"
	@echo "  make release-snapshot     Create snapshot release with GoReleaser"
	@echo ""
	@echo "Documentation:"
	@echo "  make docs-serve           Live-reload docs server"
	@echo "  make docs-build           Strict build of the docs site into site/"
	@echo "  make docs-preview         Serve the strict build exactly as GitHub Pages will"
	@echo ""
	@echo "Configuration variables:"
	@echo "  GOOS                      Go OS target (default: $(GOOS))"
	@echo "  GOARCH                    Go architecture target (default: $(GOARCH))"
	@echo "  GITHUB_USER               GitHub username (default: $(GITHUB_USER))"
	@echo "  KO_DOCKER_REPO            Container repository (default: $(KO_DOCKER_REPO))"
