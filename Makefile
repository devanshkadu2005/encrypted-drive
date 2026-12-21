ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif

.PHONY: demo
demo:
	cargo build --release --locked -p drive-server -p drive-cli
	$(PYTHON) attack-lab/demo.py
