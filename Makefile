# winrun — build/test/install.
#
# Sources live on exFAT (no exec bits), so build artifacts default to the
# root disk: cargo build scripts and proc-macros must be executable.

CARGO_TARGET_DIR ?= $(HOME)/winrun-target
export CARGO_TARGET_DIR

PREFIX ?= /usr/local
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

.PHONY: build check install dist

build:
	cargo build --release

# The gate: same three checks every milestone must pass.
check:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

install: build
	install -Dm755 "$(CARGO_TARGET_DIR)/release/winrun" "$(DESTDIR)$(PREFIX)/bin/winrun"
	@echo "installed $(DESTDIR)$(PREFIX)/bin/winrun — now run: winrun register"

dist:
	tar --exclude=./.git --exclude=./target --exclude=./tests/fixtures --exclude=./packaging/src --exclude=./packaging/pkg --exclude='./*.tar.gz' --exclude='*.pkg.tar.zst' --transform 's,^\.,winrun-$(VERSION),' -czf "$(CARGO_TARGET_DIR)/winrun-$(VERSION).tar.gz" .
	mv "$(CARGO_TARGET_DIR)/winrun-$(VERSION).tar.gz" "winrun-$(VERSION).tar.gz"
	@sha256sum "winrun-$(VERSION).tar.gz"
