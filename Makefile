ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif

.PHONY: demo installer
demo:
	cargo build --release --locked -p drive-server -p drive-cli
	$(PYTHON) attack-lab/demo.py

# Windows only. Needs NSIS (nsis.sourceforge.io); set MAKENSIS if it isn't on the path.
MAKENSIS ?= makensis
VERSION := $(shell $(PYTHON) -c "import tomllib; print(tomllib.load(open('Cargo.toml', 'rb'))['workspace']['package']['version'])")
installer:
	cargo build --release --locked
	"$(MAKENSIS)" -V2 -WX -DVERSION=$(VERSION) app/installer.nsi
