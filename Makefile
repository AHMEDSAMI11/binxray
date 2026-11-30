.PHONY: install dev test lint demo clean

install:       ## Install BinXray
	pip install .

dev:           ## Install in editable mode with dev tools
	pip install -e ".[dev]"

test:          ## Run the test suite
	pytest -v

lint:          ## Run ruff linter
	ruff check binxray tests

demo:          ## Analyze the bundled demo sample
	binxray analyze examples/demo_sample.exe

clean:         ## Remove build artifacts and caches
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
