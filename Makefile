# allwebproxy - build helpers

BIN := tmp/allwebproxy
PKG := ./cmd/allwebproxy
GO  ?= go
export CGO_ENABLED := 0

.PHONY: all build test e2e vet run docker clean

all: build

build:
	$(GO) build -trimpath -o $(BIN) $(PKG)

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

# Requires node on PATH: drives the real binary through the real frontend crypto.
e2e: build
	node test/e2e.js ./$(BIN)

run: build
	$(BIN) --listen :8080

docker:
	docker build -t allwebproxy:latest .

clean:
	rm -rf tmp dist
