.DEFAULT_GOAL := lint

GO ?= go
NPM ?= npm
GO_HOST_OS := $(shell "$(GO)" env GOHOSTOS)
GO_HOST_ARCH := $(shell "$(GO)" env GOHOSTARCH)
GO_HOST_EXE := $(if $(filter windows,$(GO_HOST_OS)),.exe)
GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := .bin/golangci-lint/$(GOLANGCI_LINT_VERSION)/golangci-lint$(GO_HOST_EXE)
MARKDOWNLINT_VERSION := 0.24.2
MARKDOWNLINT_PREFIX := .bin/markdownlint-cli2/$(MARKDOWNLINT_VERSION)
MARKDOWNLINT := $(MARKDOWNLINT_PREFIX)/node_modules/.bin/markdownlint-cli2$(if $(filter windows,$(GO_HOST_OS)),.cmd)

.PHONY: setup-tools fmt fmt-go lint lint-go lint-markdown

setup-tools: $(GOLANGCI_LINT) $(MARKDOWNLINT)

# Build the pinned tool for the host independently of the project's Go module.
$(GOLANGCI_LINT):
	GOWORK=off GOOS="$(GO_HOST_OS)" GOARCH="$(GO_HOST_ARCH)" \
		GOBIN="$(abspath $(dir $@))" "$(GO)" install \
		github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(MARKDOWNLINT):
	"$(NPM)" install --prefix "$(abspath $(MARKDOWNLINT_PREFIX))" \
		--no-save --ignore-scripts --no-fund --no-audit markdownlint-cli2@$(MARKDOWNLINT_VERSION)

fmt: fmt-go

fmt-go: | $(GOLANGCI_LINT)
	GOWORK=off "$(GOLANGCI_LINT)" fmt --config .golangci.yml ./...

lint: lint-go lint-markdown

lint-go: | $(GOLANGCI_LINT)
	GOWORK=off "$(GO)" mod tidy -diff
	"$(GOLANGCI_LINT)" config verify --config .golangci.yml
	GOWORK=off "$(GOLANGCI_LINT)" run --config .golangci.yml ./...

lint-markdown: | $(MARKDOWNLINT)
	"$(MARKDOWNLINT)"
