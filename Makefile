# Makefile — outil de la suite Casse. Compilation croisée Linux → Windows, sans cgo.
TOOL     := $(notdir $(CURDIR))
GO       ?= go
GOLANGCI ?= $(shell $(GO) env GOPATH)/bin/golangci-lint
VERSION  ?= $(shell git describe --tags --match 'v*' --always --dirty 2>/dev/null | sed 's/^v//' || echo 0.0.0-dev)
COMMIT   ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo inconnu)
DATE     ?= $(shell git log -1 --format=%cI 2>/dev/null || echo inconnue)
PKG_BI   := github.com/maxb1906/socle/v2/buildinfo
LDFLAGS  := -s -w -buildid= -X $(PKG_BI).Version=$(VERSION) -X $(PKG_BI).Commit=$(COMMIT) -X $(PKG_BI).Date=$(DATE) -H windowsgui
ARCHS    ?= amd64 arm64

.PHONY: all fmt test vet lint windows locales

all: fmt vet test lint windows

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . ; exit 1)

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...
	GOOS=windows $(GO) vet ./...

lint:
	$(GOLANGCI) run ./...
	GOOS=windows $(GOLANGCI) run ./...

locales:
	python3 ../../casse/tools/i18nmerge.py internal/loc/locales i18n/tool.py

windows:
	@set -e; for a in $(ARCHS); do \
	  CGO_ENABLED=0 GOOS=windows GOARCH=$$a $(GO) build -trimpath -buildvcs=false -tags desktop,production \
	    -ldflags "$(LDFLAGS)" -o dist/windows-$$a/$(TOOL).exe ./cmd/$(TOOL) ; \
	  echo "→ dist/windows-$$a/$(TOOL).exe"; done
