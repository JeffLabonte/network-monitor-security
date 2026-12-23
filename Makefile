.DEFAULT_GOAL := help

CARGO ?= cargo
CONFIG ?= config.toml

PREFIX ?= /usr
SYSTEMD_UNIT_DIR ?= /etc/systemd/system
CONFIG_DIR ?= /etc/network-monitor

.PHONY: help setup run dashboard validate test lint fmt build capture-capability wireless-prerequisites install status journal clean

help:
	@printf '%s\n' \
		'Network Monitor commands:' \
		'  make setup     Create config.toml, build, and validate the workspace' \
		'  make run       Start the passive monitor runtime' \
		'  make dashboard Open http://127.0.0.1:8080 after starting the runtime' \
		'  make capture-capability Grant the built binary CAP_NET_RAW for capture' \
		'  make wireless-prerequisites List existing Linux wireless interfaces (no mode changes)' \
		'  make install    Install the release binary, config, and systemd unit (sudo)' \
		'  make validate  Validate CONFIG (default: config.toml)' \
		'  make status     Show the systemd service status' \
		'  make journal    Follow recent service journal entries' \
		'  make test      Run workspace tests' \
		'  make lint      Run Clippy' \
		'  make fmt       Check formatting' \
		'  make build     Build the workspace' \
		'  make clean     Remove Cargo build output'

setup:
	@command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libpcap || { \
		echo "libpcap development files are required (for Debian/Ubuntu: libpcap-dev)" >&2; \
		exit 1; \
	}
	@command -v "$(CARGO)" >/dev/null 2>&1 || { \
		echo "cargo is required; install Rust from https://rustup.rs/" >&2; \
		exit 1; \
	}
	@if [ ! -f "$(CONFIG)" ]; then \
		cp config.example.toml "$(CONFIG)"; \
		echo "Created $(CONFIG) from config.example.toml"; \
	else \
		echo "Using existing $(CONFIG)"; \
	fi
	$(CARGO) build --workspace
	$(MAKE) validate CONFIG="$(CONFIG)"

run: setup
	$(CARGO) run -- --config "$(CONFIG)" run

dashboard:
	@echo "Start 'make run', then open http://127.0.0.1:8080"

capture-capability: build
	@command -v sudo >/dev/null 2>&1 || { \
		echo "sudo is required to grant CAP_NET_RAW to the binary" >&2; \
		exit 1; \
	}
	sudo setcap cap_net_raw=eip target/debug/network-monitor
	@echo "CAP_NET_RAW granted to target/debug/network-monitor"

wireless-prerequisites:
	@test "$$(uname -s)" = Linux || { echo "wireless observation requires Linux" >&2; exit 1; }
	@command -v iw >/dev/null 2>&1 || { echo "iw is required to inspect wireless interfaces" >&2; exit 1; }
	@iw dev
	@echo "Provision a monitor-mode interface separately, then set [wireless].interface."

validate:
	$(CARGO) run -- --config "$(CONFIG)" validate-config

test:
	$(CARGO) test --workspace

lint:
	$(CARGO) clippy --workspace --all-targets

fmt:
	$(CARGO) fmt --all

build:
	$(CARGO) build --workspace

clean:
	$(CARGO) clean

install:
	$(CARGO) build --workspace --release
	@command -v sudo >/dev/null 2>&1 || { echo "sudo is required" >&2; exit 1; }
	sudo useradd --system --no-create-home --shell /usr/sbin/nologin network-monitor 2>/dev/null || true
	sudo install -d -m 0750 "$(CONFIG_DIR)"
	sudo install -d -m 0750 /var/lib/network-monitor
	sudo install -m 0755 target/release/network-monitor "$(PREFIX)/bin/network-monitor"
	sudo install -m 0640 config.toml "$(CONFIG_DIR)/config.toml"
	sudo install -m 0644 deploy/systemd/network-monitor.service "$(SYSTEMD_UNIT_DIR)/network-monitor.service"
	sudo systemctl daemon-reload
	@echo "Create $(CONFIG_DIR)/network-monitor.env mode 0600 for notification secrets, then run:"
	@echo "  sudo systemctl enable --now network-monitor"

status:
	systemctl --no-pager status network-monitor

journal:
	journalctl --unit network-monitor --no-pager -n 100 -f
