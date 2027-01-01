.PHONY: proto build build-server build-agent build-helper build-simagent web test test-go test-web lint release

GO ?= go
NPM ?= npm
VERSION ?= 1.0.0
LDFLAGS := -s -w -X main.version=$(VERSION)
PROTOC ?= .tools/protoc/bin/protoc.exe
PROTOC_GEN_GO ?= .tools/bin/protoc-gen-go.exe
PROTOC_GEN_GO_GRPC ?= .tools/bin/protoc-gen-go-grpc.exe

proto:
	$(PROTOC) --plugin=protoc-gen-go=$(PROTOC_GEN_GO) --plugin=protoc-gen-go-grpc=$(PROTOC_GEN_GO_GRPC) \
		-I proto --go_out=. --go_opt=module=github.com/mkzhou1991/micro-ops \
		--go-grpc_out=. --go-grpc_opt=module=github.com/mkzhou1991/micro-ops \
		proto/agent.proto proto/helper.proto

web:
	cd web && $(NPM) ci --no-audit --no-fund && $(NPM) run build

build-server:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/micromgr ./cmd/micromgr

build-agent:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/micromgr-agent ./cmd/micromgr-agent

build-helper:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/micromgr-helper ./cmd/micromgr-helper

build-simagent:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/micromgr-simagent ./cmd/micromgr-simagent

build: web build-server build-agent build-helper build-simagent

test: test-go

test-go:
	$(GO) test ./...

test-web:
	cd web && $(NPM) run test --if-present

lint:
	$(GO) vet ./...
