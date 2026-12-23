#!/usr/bin/env bash
# ==============================================================================
# cro (libkrun-microvm) Automated Installation Script
# Supports: macOS (Apple Silicon / Intel) & Linux (Ubuntu/Debian, Fedora/RHEL, Arch)
# ==============================================================================

set -euo pipefail

# --- Color Formatting (respects NO_COLOR and non-TTY streams) ---
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD='\033[1m'
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[0;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    NC='\033[0m'
else
    BOLD=''
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    CYAN=''
    NC=''
fi

log_info() {
    printf "%b[INFO]%b %s\n" "${BLUE}${BOLD}" "${NC}" "$1"
}

log_success() {
    printf "%b[OK]%b %s\n" "${GREEN}${BOLD}" "${NC}" "$1"
}

log_warn() {
    printf "%b[WARN]%b %s\n" "${YELLOW}${BOLD}" "${NC}" "$1"
}

log_error() {
    printf "%b[ERROR]%b %s\n" "${RED}${BOLD}" "${NC}" "$1" >&2
}

log_step() {
    printf "\n%b==> %s%b\n" "${CYAN}${BOLD}" "$1" "${NC}"
}

# --- Determine Script, Root, and Workspace Directory ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/krun-microvm/Cargo.toml" ]; then
    ROOT_DIR="$SCRIPT_DIR"
    WORKSPACE_DIR="$SCRIPT_DIR/krun-microvm"
elif [ -f "$SCRIPT_DIR/Cargo.toml" ]; then
    WORKSPACE_DIR="$SCRIPT_DIR"
    ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
else
    ROOT_DIR="$SCRIPT_DIR"
    WORKSPACE_DIR="$SCRIPT_DIR"
fi

cd "$WORKSPACE_DIR"

# --- Default Options ---
BUILD_MODE="release"
DO_BUILD=true
LOCKED_BUILD=false
PREREQS_ONLY=false
SKIP_DEPS=false
SKIP_SUBMODULES=false
AUTO_YES=false
DO_SIGN=true
DRY_RUN=false
DO_UNINSTALL=false
PREFIX=""

BINARIES=("microvm" "microvm-runner" "containerd-shim-krun-v2" "krun-operator")

# --- Usage Banner ---
print_help() {
    printf "%b" "${BOLD}cro (libkrun-microvm) Installer${NC}
Automated prerequisite checker, builder, code-signer, and installer for cro microVMs.

${BOLD}USAGE:${NC}
    ./install.sh [OPTIONS]

${BOLD}OPTIONS:${NC}
    --prefix <DIR>       Destination directory for binaries (default: /usr/local/bin or ~/.local/bin)
    --prefix=<DIR>       Same as --prefix <DIR>
    --debug              Build with debug profile instead of release
    --locked             Pass --locked to cargo build for reproducible builds
    --no-build           Skip cargo build (use already compiled binaries from target/)
    --prereqs-only       Check/install prerequisites and update submodules, then exit
    --skip-deps          Skip checking/installing system dependencies (libkrun, rust, etc.)
    --skip-submodules    Skip updating git submodules (libkrun, libkrunfw)
    --no-sign            Skip macOS codesign with Hypervisor entitlements
    --dry-run            Show actions without building, signing, installing, or removing files
    --uninstall          Remove installed cro/microvm binaries from --prefix and exit
    -y, --yes            Non-interactive mode (automatic yes to package manager prompts)
    -h, --help           Show this help message and exit

${BOLD}BINARIES INSTALLED:${NC}
    - cro / microvm               Core CLI tool for running OCI images & sandboxes
    - microvm-runner              MicroVM supervisor and init launcher
    - containerd-shim-krun-v2     Containerd v2 runtime shim for Kubernetes
    - krun-operator               Pure-Rust Kubernetes Operator (kube-rs)

"
}

# --- Helper: find nearest existing ancestor directory ---
nearest_existing_dir() {
    local dir="$1"
    while [ ! -d "$dir" ]; do
        local parent
        parent="$(dirname "$dir")"
        if [ "$parent" = "$dir" ]; then
            break
        fi
        dir="$parent"
    done
    printf "%s\n" "$dir"
}

# --- Helper: determine whether sudo is needed for PREFIX ---
resolve_sudo_for_prefix() {
    local target="$1"
    local check_dir
    check_dir="$(nearest_existing_dir "$target")"
    if [ -w "$check_dir" ]; then
        printf ""
        return 0
    fi
    if [ "$(id -u)" -eq 0 ]; then
        printf ""
        return 0
    fi
    if ! command -v sudo &>/dev/null; then
        log_error "No write permission to $check_dir and sudo is not available."
        exit 1
    fi
    printf "sudo"
}

# --- Parse Arguments ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            if [ "$#" -lt 2 ] || [ -z "$2" ] || [[ "$2" == -* ]]; then
                log_error "--prefix requires a destination directory."
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            if [ -z "$PREFIX" ] || [[ "$PREFIX" == -* ]]; then
                log_error "--prefix requires a destination directory."
                exit 1
            fi
            shift
            ;;
        --debug)
            BUILD_MODE="debug"
            shift
            ;;
        --locked)
            LOCKED_BUILD=true
            shift
            ;;
        --prereqs-only)
            PREREQS_ONLY=true
            shift
            ;;
        --no-build)
            DO_BUILD=false
            shift
            ;;
        --skip-deps)
            SKIP_DEPS=true
            shift
            ;;
        --skip-submodules)
            SKIP_SUBMODULES=true
            shift
            ;;
        --no-sign)
            DO_SIGN=false
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --uninstall)
            DO_UNINSTALL=true
            shift
            ;;
        -y|--yes)
            AUTO_YES=true
            shift
            ;;
        -h|--help)
            print_help
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            print_help
            exit 1
            ;;
    esac
done

# --- Determine Install Prefix ---
if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" -eq 0 ] || [ -w "/usr/local/bin" ]; then
        PREFIX="/usr/local/bin"
    else
        PREFIX="$HOME/.local/bin"
    fi
fi

# --- Uninstall Mode ---
if [ "$DO_UNINSTALL" = true ]; then
    log_step "Uninstalling cro (libkrun-microvm) from $PREFIX"
    SUDO_CMD=""
    if [ "$DRY_RUN" = false ] && [ -d "$PREFIX" ]; then
        SUDO_CMD="$(resolve_sudo_for_prefix "$PREFIX")"
    fi
    REMOVED=0
    for name in "${BINARIES[@]}" "cro"; do
        target="$PREFIX/$name"
        if [ -e "$target" ] || [ -L "$target" ]; then
            if [ "$DRY_RUN" = true ]; then
                log_info "[dry-run] Would remove $target"
            else
                log_info "Removing $target"
                ${SUDO_CMD:+$SUDO_CMD }rm -f "$target"
            fi
            REMOVED=$((REMOVED + 1))
        fi
    done
    if [ "$REMOVED" -eq 0 ]; then
        log_info "No cro/microvm binaries found in $PREFIX."
    elif [ "$DRY_RUN" = true ]; then
        log_success "Dry run complete ($REMOVED item(s) would be removed)."
    else
        log_success "Removed $REMOVED item(s) from $PREFIX."
    fi
    exit 0
fi

# --- System Detection ---
OS="$(uname -s)"
ARCH="$(uname -m)"

printf "%b======================================================%b\n" "${BOLD}" "${NC}"
printf "%b     cro (libkrun-microvm) Installation Tool         %b\n" "${CYAN}${BOLD}" "${NC}"
printf "%b======================================================%b\n" "${BOLD}" "${NC}"
printf "OS:                  %b%s%b\n" "${BOLD}" "$OS" "${NC}"
printf "Architecture:        %b%s%b\n" "${BOLD}" "$ARCH" "${NC}"
printf "Root Directory:      %b%s%b\n" "${BOLD}" "$ROOT_DIR" "${NC}"
printf "Workspace:           %b%s%b\n" "${BOLD}" "$WORKSPACE_DIR" "${NC}"
printf "Target Directory:    %b%s%b\n" "${BOLD}" "$PREFIX" "${NC}"
printf "Build Profile:       %b%s%b\n" "${BOLD}" "$BUILD_MODE" "${NC}"
if [ "$DRY_RUN" = true ]; then
    printf "Mode:                %bdry-run%b\n" "${YELLOW}${BOLD}" "${NC}"
fi
printf "%b======================================================%b\n\n" "${BOLD}" "${NC}"

# ==============================================================================
# 0. GIT SUBMODULES UPDATE
# ==============================================================================
if [ "$SKIP_SUBMODULES" = false ]; then
    if [ -d "$ROOT_DIR/.git" ] || [ -f "$ROOT_DIR/.git" ]; then
        log_step "Updating Git Submodules (libkrun & libkrunfw)"
        if command -v git &>/dev/null; then
            if [ "$DRY_RUN" = true ]; then
                log_info "[dry-run] Would run: git submodule update --init --recursive in $ROOT_DIR"
            else
                log_info "Ensuring submodules are checked out in $ROOT_DIR..."
                if ! (cd "$ROOT_DIR" && git submodule update --init --recursive); then
                    log_error "Git submodule update failed. Fix the error or use --skip-submodules to skip this step."
                    exit 1
                fi
                log_success "Submodules verified."
            fi
        else
            log_warn "git command not found; skipping submodule update."
        fi
    fi
fi

# ==============================================================================
# 1. PREREQUISITE CHECK & INSTALLATION
# ==============================================================================
if [ "$SKIP_DEPS" = false ]; then
    log_step "Checking System Virtualization & Prerequisites"

    # --------------------------------------------------------------------------
    # macOS (Darwin)
    # --------------------------------------------------------------------------
    if [ "$OS" = "Darwin" ]; then
        log_info "Detected macOS Darwin ($ARCH)"

        if [ "$ARCH" != "arm64" ]; then
            log_warn "Running on non-ARM64 architecture ($ARCH). Apple Silicon (M1/M2/M3/M4) is strongly recommended for full GPU and Hypervisor acceleration."
        else
            log_success "Apple Silicon architecture confirmed (Hypervisor.framework ready)."
        fi

        if ! command -v brew &>/dev/null; then
            log_error "Homebrew is required on macOS to install libkrun and libkrunfw."
            printf "Install Homebrew via: /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"\n"
            exit 1
        else
            log_success "Homebrew detected: $(brew --version | head -n 1)"
        fi

        LIBKRUN_FOUND=false
        if [ -f "/opt/homebrew/lib/libkrun.dylib" ] || [ -f "/usr/local/lib/libkrun.dylib" ] || brew list libkrun &>/dev/null || (command -v pkg-config &>/dev/null && pkg-config --exists libkrun); then
            LIBKRUN_FOUND=true
        fi

        if [ "$LIBKRUN_FOUND" = true ]; then
            log_success "libkrun and libkrunfw libraries are installed."
        elif [ "$DRY_RUN" = true ]; then
            log_info "[dry-run] Would tap slp/krun and install libkrun libkrunfw protobuf via Homebrew."
        else
            log_info "libkrun / libkrunfw not found. Installing via Homebrew tap slp/krun..."
            brew tap slp/krun
            brew install libkrun libkrunfw
            log_success "libkrun and libkrunfw installed successfully via Homebrew."
        fi

        if ! command -v protoc &>/dev/null; then
            if [ "$DRY_RUN" = true ]; then
                log_info "[dry-run] Would install protobuf via Homebrew."
            else
                log_info "protobuf (protoc) not found. Installing via Homebrew..."
                brew install protobuf
            fi
        fi

    # --------------------------------------------------------------------------
    # Linux
    # --------------------------------------------------------------------------
    elif [ "$OS" = "Linux" ]; then
        log_info "Detected Linux ($ARCH)"

        if [ -e "/dev/kvm" ]; then
            log_success "Hardware virtualization device (/dev/kvm) detected."
            if [ ! -r "/dev/kvm" ] || [ ! -w "/dev/kvm" ]; then
                log_warn "Current user does not have read/write permissions for /dev/kvm."
                log_info "You may need to run: sudo usermod -aG kvm \$USER (then log out and back in)."
            fi
        else
            log_warn "/dev/kvm not found. Checking if KVM kernel modules are loaded..."
            if command -v lsmod &>/dev/null && lsmod | grep -q kvm; then
                log_warn "KVM kernel module is loaded but /dev/kvm is missing. Check dmesg or virtualization settings in your BIOS/hypervisor."
            else
                log_error "KVM hardware virtualization is not available or kernel module is not loaded."
                log_info "Try loading KVM module: sudo modprobe kvm && (sudo modprobe kvm_intel || sudo modprobe kvm_amd)"
                log_info "If running inside a cloud VM, ensure Nested Virtualization is enabled."
            fi
        fi

        if [ "$DRY_RUN" = true ]; then
            log_info "[dry-run] Would verify/install build tools, protobuf-compiler, libkrun, and libkrunfw."
        elif command -v dnf &>/dev/null; then
            log_info "Detected Fedora / RHEL / CentOS environment."
            if ! dnf list installed libkrun &>/dev/null; then
                log_info "Installing libkrun, libkrunfw, and build dependencies via Fedora Copr..."
                sudo dnf install -y dnf-plugins-core gcc make curl pkgconfig protobuf-compiler
                sudo dnf copr enable -y slp/krun
                sudo dnf install -y libkrun libkrunfw libkrun-devel
            else
                log_success "libkrun is already installed via dnf."
            fi
        elif command -v apt-get &>/dev/null; then
            log_info "Detected Debian / Ubuntu environment."
            sudo apt-get update -qq
            sudo apt-get install -y -qq build-essential pkg-config libssl-dev curl protobuf-compiler
            if [ ! -f "/usr/lib/libkrun.so" ] && [ ! -f "/usr/local/lib/libkrun.so" ] && [ ! -f "/usr/lib/$(uname -m)-linux-gnu/libkrun.so" ]; then
                log_warn "libkrun shared library not found in default paths."
                log_info "Please ensure libkrun and libkrunfw are installed (e.g. from https://github.com/containers/libkrun)."
            else
                log_success "libkrun shared library detected."
            fi
        elif command -v pacman &>/dev/null; then
            log_info "Detected Arch Linux environment."
            sudo pacman -S --needed --noconfirm base-devel curl git protobuf
            if ! pacman -Qi libkrun &>/dev/null; then
                log_info "Install libkrun and libkrunfw from AUR: yay -S libkrun libkrunfw"
            fi
        fi

    else
        log_error "Unsupported operating system: $OS. libkrun requires Linux (KVM) or macOS (Hypervisor.framework)."
        exit 1
    fi

    # --------------------------------------------------------------------------
    # Rust Toolchain
    # --------------------------------------------------------------------------
    log_info "Checking Rust toolchain..."
    if ! command -v cargo &>/dev/null || ! command -v rustc &>/dev/null; then
        if [ "$DRY_RUN" = true ]; then
            log_info "[dry-run] Would install Rust toolchain via rustup."
        else
            log_info "Rust toolchain not found. Installing via rustup..."
            if [ "$AUTO_YES" = true ] || [ ! -t 0 ]; then
                curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
            else
                curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
            fi
            # shellcheck source=/dev/null
            source "$HOME/.cargo/env"
            log_success "Rust toolchain installed: $(rustc --version)"
        fi
    else
        log_success "Rust toolchain detected: $(cargo --version) | $(rustc --version)"
    fi
else
    log_info "Skipping dependency checks (--skip-deps specified)."
fi

if [ "$PREREQS_ONLY" = true ]; then
    log_success "Prerequisite checks completed. No binaries were built or installed."
    exit 0
fi

# ==============================================================================
# 2. CARGO BUILD
# ==============================================================================
if [ "$DO_BUILD" = true ]; then
    log_step "Building Workspace Binaries ($BUILD_MODE mode)"

    BUILD_FLAGS=("--workspace")
    if [ "$LOCKED_BUILD" = true ]; then
        BUILD_FLAGS+=("--locked")
    fi
    if [ "$BUILD_MODE" = "release" ]; then
        BUILD_FLAGS+=("--release")
    fi

    if [ "$DRY_RUN" = true ]; then
        log_info "[dry-run] Would run: cargo build ${BUILD_FLAGS[*]}"
    else
        if ! command -v cargo &>/dev/null; then
            log_error "cargo command not found. Re-run without --skip-deps or install Rust via rustup."
            exit 1
        fi
        log_info "Running: cargo build ${BUILD_FLAGS[*]}"
        cargo build "${BUILD_FLAGS[@]}"
        log_success "Workspace compiled successfully."
    fi
else
    log_info "Skipping cargo build (--no-build specified)."
fi

TARGET_SUBDIR="target/$BUILD_MODE"
BIN_CLI="$TARGET_SUBDIR/microvm"
BIN_RUNNER="$TARGET_SUBDIR/microvm-runner"
BIN_SHIM="$TARGET_SUBDIR/containerd-shim-krun-v2"
BIN_OPERATOR="$TARGET_SUBDIR/krun-operator"

if [ "$DRY_RUN" = false ]; then
    for b in "$BIN_CLI" "$BIN_RUNNER" "$BIN_SHIM" "$BIN_OPERATOR"; do
        if [ ! -f "$b" ]; then
            log_error "Binary not found: $b. Did compilation fail?"
            exit 1
        fi
    done
fi

# ==============================================================================
# 3. MACOS CODE SIGNING (HYPERVISOR ENTITLEMENT)
# ==============================================================================
if [ "$OS" = "Darwin" ] && [ "$DO_SIGN" = true ]; then
    log_step "Applying macOS Hypervisor.framework Code Signing Entitlements"

    ENTITLEMENTS_FILE="$WORKSPACE_DIR/entitlements.plist"
    if [ ! -f "$ENTITLEMENTS_FILE" ] && [ -f "$ROOT_DIR/krun-microvm/entitlements.plist" ]; then
        ENTITLEMENTS_FILE="$ROOT_DIR/krun-microvm/entitlements.plist"
    elif [ ! -f "$ENTITLEMENTS_FILE" ] && [ -f "$ROOT_DIR/entitlements.plist" ]; then
        ENTITLEMENTS_FILE="$ROOT_DIR/entitlements.plist"
    fi

    if [ "$DRY_RUN" = true ]; then
        log_info "[dry-run] Would codesign ${BINARIES[*]} with $ENTITLEMENTS_FILE"
    elif [ -f "$ENTITLEMENTS_FILE" ]; then
        log_info "Signing binaries with $ENTITLEMENTS_FILE..."
        for b in "$BIN_RUNNER" "$BIN_CLI" "$BIN_SHIM" "$BIN_OPERATOR"; do
            codesign --entitlements "$ENTITLEMENTS_FILE" --force -s - "$b"
        done
        log_success "All binaries signed with com.apple.security.hypervisor entitlement."
    else
        log_warn "entitlements.plist not found; skipping codesign."
    fi
fi

# ==============================================================================
# 4. INSTALL BINARIES TO PREFIX
# ==============================================================================
log_step "Installing Binaries to $PREFIX"

if [ "$DRY_RUN" = true ]; then
    for name in "${BINARIES[@]}"; do
        log_info "[dry-run] Would install $TARGET_SUBDIR/$name -> $PREFIX/$name"
    done
    log_info "[dry-run] Would link cro -> $PREFIX/cro (targeting microvm)"
    log_success "Dry run complete. No files were modified."
    exit 0
fi

SUDO_CMD="$(resolve_sudo_for_prefix "$PREFIX")"
if [ -n "$SUDO_CMD" ]; then
    log_info "Target directory $PREFIX requires root privileges."
fi

if [ ! -d "$PREFIX" ]; then
    ${SUDO_CMD:+$SUDO_CMD }mkdir -p "$PREFIX"
fi

install_bin() {
    local src="$1"
    local name="$2"
    log_info "Installing $name -> $PREFIX/$name"
    ${SUDO_CMD:+$SUDO_CMD }install -m 755 "$src" "$PREFIX/$name"
}

install_bin "$BIN_CLI" "microvm"
log_info "Linking cro -> $PREFIX/cro"
${SUDO_CMD:+$SUDO_CMD }ln -sf microvm "$PREFIX/cro"
install_bin "$BIN_RUNNER" "microvm-runner"
install_bin "$BIN_SHIM" "containerd-shim-krun-v2"
install_bin "$BIN_OPERATOR" "krun-operator"

log_success "All binaries successfully installed to $PREFIX (cro & microvm available)."

# ==============================================================================
# 5. POST-INSTALL VERIFICATION & SYSTEM STATUS
# ==============================================================================
log_step "Running Preflight Verification"

if [[ ":$PATH:" != *":$PREFIX:"* ]]; then
    log_warn "$PREFIX is not in your current PATH."
    log_info "Add it to your shell configuration (.bashrc, .zshrc):"
    printf "    export PATH=\"%s:\$PATH\"\n\n" "$PREFIX"
fi

if command -v "$PREFIX/microvm" &>/dev/null; then
    "$PREFIX/microvm" preflight || true
    printf "\n"
    "$PREFIX/microvm" info || true
fi

printf "\n%b======================================================%b\n" "${GREEN}${BOLD}" "${NC}"
printf "%b     cro (libkrun-microvm) Installed Successfully!   %b\n" "${GREEN}${BOLD}" "${NC}"
printf "%b======================================================%b\n" "${GREEN}${BOLD}" "${NC}"
printf "%b" "
${BOLD}Quickstart Commands:${NC}
  Run an OCI image in a microVM:
    ${CYAN}cro run alpine:latest -- echo \"Hello from isolated microVM!\"${NC}

  View running microVMs:
    ${CYAN}cro ps${NC}

  Stream real-time CPU & memory telemetry:
    ${CYAN}cro stats${NC}

  Inspect system & cache status:
    ${CYAN}cro info${NC}

  Uninstall later:
    ${CYAN}./install.sh --uninstall --prefix \"$PREFIX\"${NC}

  Configure containerd for Kubernetes:
    See ${CYAN}krun-microvm/k8s/README.md${NC} for RuntimeClass and containerd config.

"
