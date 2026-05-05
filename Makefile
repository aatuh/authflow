.PHONY: fmt lint test finalize

GO ?= go
GOENV ?= GOWORK=off
ADAPTERS := adapters/googleidtoken adapters/resendotp

fmt:
	gofmt -w .

lint:
	test -z "$$(gofmt -l .)"
	$(GOENV) $(GO) vet ./...
	for dir in $(ADAPTERS); do (cd $$dir && $(GOENV) $(GO) vet ./...); done

test:
	$(GOENV) $(GO) test ./...
	for dir in $(ADAPTERS); do (cd $$dir && $(GOENV) $(GO) test ./...); done

finalize: lint test
