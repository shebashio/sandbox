# SHE BASH Sandbox developer targets. `make help` lists them.

SHELL := /bin/bash
PROFILE ?= debug
CARGO_PROFILE_FLAG := $(if $(filter release,$(PROFILE)),--release,)
BIN := target/$(PROFILE)
SBX_HOME ?= $(HOME)/Library/Application Support/sbx
ENTITLEMENTS := crates/sbxd/sbxd.entitlements
PREFIX ?= $(HOME)/.local
BINDIR := $(PREFIX)/bin
INSTALL_BINS := sbx sbxd git-remote-sbx

# Guest architecture for `make guest` / `make guest-install`: arm64 or x86_64,
# default the build host's. The host's own architecture builds into
# target/guest, another into target/guest-<arch> (guest/build.sh).
HOST_GUEST_ARCH := $(if $(filter arm64 aarch64,$(shell uname -m)),arm64,x86_64)
ARCH ?= $(HOST_GUEST_ARCH)
GUEST_DIR := target/guest$(if $(filter $(HOST_GUEST_ARCH),$(ARCH)),,-$(ARCH))
GUEST_KERNEL := $(if $(filter x86_64,$(ARCH)),vmlinux,Image)

.PHONY: help web web-check build sbx sbxd install install-daemon pkg guest guest-install test lint deny smoke smoke-agent demo fuzz clean-guest template-lock template-scan

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

web: ## Build the browser UI into web/dist (embedded by the next sbx build; needs Node 22.12+)
	cd web && npm ci --ignore-scripts && npm run build

web-check: ## Browser UI: type-check, unit tests and npm audit
	cd web && npm ci --ignore-scripts && npm run typecheck && npm test && npm audit --audit-level=high

build: sbx sbxd ## Build sbx and a signed sbxd

sbx: ## Build the CLI
	cargo build $(CARGO_PROFILE_FLAG) -p sbx

sbxd: ## Build sbxd and sign it with the virtualization entitlement (ad hoc)
	cargo build $(CARGO_PROFILE_FLAG) -p sbxd
	codesign --force --sign - --entitlements $(ENTITLEMENTS) $(BIN)/sbxd
	@codesign -d --entitlements - $(BIN)/sbxd 2>/dev/null | grep -q com.apple.security.virtualization \
	  && echo "sbxd signed with com.apple.security.virtualization"

install: build ## Copy sbx, sbxd and git-remote-sbx into $PREFIX/bin (default ~/.local)
	install -d -m 755 "$(BINDIR)"
	@# Through a new name and a rename: a running sbxd keeps its own file,
	@# and a symlink left by an earlier setup is replaced, not followed.
	@for b in $(INSTALL_BINS); do \
	  install -m 755 "$(BIN)/$$b" "$(BINDIR)/.$$b.new" && mv -f "$(BINDIR)/.$$b.new" "$(BINDIR)/$$b" || exit 1; \
	done
	@codesign -d --entitlements - "$(BINDIR)/sbxd" 2>/dev/null | grep -q com.apple.security.virtualization \
	  || { echo "$(BINDIR)/sbxd lacks the virtualization entitlement" >&2; exit 1; }
	@echo "installed $(INSTALL_BINS) into $(BINDIR)"
	@case ":$$PATH:" in *":$(BINDIR):"*) ;; *) echo "note: $(BINDIR) is not on PATH";; esac

install-daemon: install ## make install, then restart sbxd from there (running sandboxes are saved and resume)
	"$(BINDIR)/sbx" daemon install

pkg: ## Release tarball, .pkg and Homebrew formula into target/dist (needs `make guest` and `make web`)
	scripts/package.sh

.PHONY: linux-packages
linux-packages: ## Linux only: tarball, .deb and .rpm (and the server .deb and .rpm) for this arch into target/dist (needs the guest, cargo-deb, cargo-generate-rpm, make web)
	scripts/package-linux.sh

guest: ## Build the guest kernel, builder disk and init (Docker) for ARCH=arm64|x86_64 (default: host)
	guest/build.sh "$(ARCH)"

guest-install: ## Copy the ARCH guest kernel, builder disk and init into $SBX_HOME/guest
	@case "$(ARCH)" in arm64|x86_64) ;; *) echo "ARCH must be arm64 or x86_64, not '$(ARCH)'" >&2; exit 2;; esac
	install -d -m 700 "$(SBX_HOME)" "$(SBX_HOME)/guest"
	install -m 600 $(GUEST_DIR)/$(GUEST_KERNEL) $(GUEST_DIR)/builder.img $(GUEST_DIR)/sbx-init "$(SBX_HOME)/guest/"
	@echo "installed the $(ARCH) guest into $(SBX_HOME)/guest"

test: ## Unit and integration tests (no VM)
	cargo test --workspace

lint: ## fmt, clippy (host and guest targets)
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy -p sbx-init --target aarch64-unknown-linux-musl --all-targets -- -D warnings
	cargo clippy -p sbx-init --target x86_64-unknown-linux-musl --all-targets -- -D warnings
	cargo clippy -p sbx-gateway --features fuzzing --all-targets -- -D warnings

deny: ## Licences, advisories, sources
	cargo deny check advisories bans licenses sources
	cargo audit

smoke: build ## Boot a real VM and run commands in it (needs `make guest`)
	scripts/vm-smoke.sh

smoke-agent: build ## Boot the agent template: Docker in the VM, `sbx run claude` (needs `make guest`, docker)
	scripts/agent-smoke.sh

demo: build ## Record the README's demo GIF on a real VM (needs `make guest`, vhs)
	scripts/demo.sh

FUZZ_TIME ?= 60
FUZZ_TOOLCHAIN ?= nightly
FUZZ_TARGETS := frame sni dns policy_resource policy_check audit_record
fuzz: ## Coverage-guided fuzzing, FUZZ_TIME seconds per target (needs nightly and cargo-fuzz)
	@for t in $(FUZZ_TARGETS); do \
	  echo "==> fuzz $$t ($(FUZZ_TIME)s)"; \
	  (cd fuzz && cargo +$(FUZZ_TOOLCHAIN) fuzz run $$t -- -max_total_time=$(FUZZ_TIME)) || exit 1; \
	done

TEMPLATE ?= base

template-lock: ## Re-pin a template to the newest Wolfi packages (TEMPLATE=base)
	scripts/template.sh lock $(TEMPLATE)

template-scan: ## Build a template from its lockfile and Trivy-scan it (TEMPLATE=base)
	scripts/template.sh scan $(TEMPLATE)

clean-guest: ## Remove built guest assets (every architecture)
	rm -rf target/guest target/guest-*
