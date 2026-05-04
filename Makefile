.PHONY: fmt lint test finalize

GO ?= go
GOENV ?= GOWORK=off

fmt:
	gofmt -w .

lint:
	test -z "$$(gofmt -l .)"
	$(GOENV) $(GO) vet ./...

test:
	$(GOENV) $(GO) test ./...

finalize: lint test
