.PHONY: test test-frontend lint run

test:
	./.venv/bin/ruff check backend desktop scripts tests
	./.venv/bin/pytest -q

test-frontend:
	docker run --rm -u "$$(id -u):$$(id -g)" -v "$$(pwd):/work:ro" -w /work node:22-alpine sh -c 'for f in frontend/app.js frontend/intro-boot.js frontend/modules/*.js; do node --check "$$f"; done && node --test tests/frontend/*.test.mjs'

lint:
	./.venv/bin/ruff check backend desktop scripts tests

run:
	./run.sh
