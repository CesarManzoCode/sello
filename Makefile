SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

.PHONY: check build

# check: format, vet and unit tests, plus the install, types and tests of the
# TypeScript harness; prints the selftest counts from the raw go test log.
check:
	@mkdir -p runs/selftest
	@pnpm -C clients/ts install --frozen-lockfile
	@pnpm -C clients/ts exec tsc --noEmit
	@log=runs/selftest/go-test.log; : > $$log; status=0; \
	node --test clients/ts/harness.test.ts > runs/selftest/node-test.log 2>&1 || { cat runs/selftest/node-test.log; status=1; }; \
	pkgs="$$(go list ./... 2>/dev/null || true)"; \
	if [ -n "$$pkgs" ]; then \
	  unformatted="$$(gofmt -l $$(go list -f "{{.Dir}}" ./...))"; \
	  if [ -n "$$unformatted" ]; then echo "gofmt: $$unformatted"; exit 1; fi; \
	  go vet ./...; \
	  go test -count=1 -v ./... > $$log 2>&1 || status=$$?; \
	fi; \
	passed=$$(grep -c -- "--- PASS:" $$log || true); \
	failed=$$(grep -c -- "--- FAIL:" $$log || true); \
	if [ $$status -ne 0 ]; then grep -E -- "--- FAIL:|^FAIL|panic:" $$log || true; fi; \
	echo "selftest: passed=$$passed failed=$$failed"; \
	if [ $$status -ne 0 ] || [ $$failed -ne 0 ]; then exit 1; fi

build:
	go build -o bin/sello ./cmd/sello
