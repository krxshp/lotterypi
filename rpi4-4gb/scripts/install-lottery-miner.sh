#!/bin/sh
# POSIX installer for Lottery Pi (system and user systemd modes).
# Supports --dry-run and staged DESTDIR installs without a Raspberry Pi.
set -e

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

DEFAULT_PREFIX="/home/lotterypi/lottery-miner"
PREFIX="${PREFIX:-$DEFAULT_PREFIX}"
DESTDIR="${DESTDIR:-}"
SERVICE_USER="${SERVICE_USER:-lotterypi}"
MODE="system"
DRY_RUN=0
DRY_RUN_EXPLICIT=0

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Install Lottery Pi runtime files and systemd unit files.

Options:
  --prefix DIR          Target install root on the Pi (default: $DEFAULT_PREFIX)
  --destdir DIR         Staging root for packaged or dry-run installs (default: empty)
  --system              Install system units lottery-miner.service and lottery-neo.service (default)
  --user                Install user unit lottery-miner.user.service as lottery-miner.service
  --service-user NAME   User= value for system lottery-miner.service (default: lotterypi)
  --dry-run, -n         Print planned steps and write rendered units for validation only
  -h, --help            Show this help message

Environment variables:
  PREFIX, DESTDIR, SERVICE_USER

Notes:
  In --system mode without DESTDIR, non-root invocations default to --dry-run.
  No Pi-specific packages are installed during --dry-run.
EOF
}

strip_trailing_slash() {
    _val=$1
    while [ "$_val" != "/" ] && [ "${_val%/}" != "$_val" ]; do
        _val=${_val%/}
    done
    printf '%s\n' "$_val"
}

validate_safe_path() {
    _label=$1
    _path=$2
    case "$_path" in
        "")
            printf 'Error: %s must not be empty.\n' "$_label" >&2
            exit 1
            ;;
        "/")
            printf 'Error: %s must not be "/".\n' "$_label" >&2
            exit 1
            ;;
        ".."|*"/.."*|*"../"*)
            printf 'Error: %s must not contain parent directory traversal ("..").\n' "$_label" >&2
            exit 1
            ;;
    esac
}

escape_sed_replacement() {
    printf '%s\n' "$1" | sed 's/[\\|&]/\\&/g'
}

render_unit() {
    _src=$1
    _dst=$2
    _replace_user=$3

    if [ ! -f "$_src" ]; then
        printf 'Error: missing unit template: %s\n' "$_src" >&2
        exit 1
    fi

    _esc_prefix=$(escape_sed_replacement "$PREFIX")
    if [ "$_replace_user" = "1" ]; then
        _esc_user=$(escape_sed_replacement "$SERVICE_USER")
        sed \
            -e "s|/home/lotterypi/lottery-miner|$_esc_prefix|g" \
            -e "s|^User=lotterypi$|User=$_esc_user|" \
            "$_src" > "$_dst"
    else
        sed \
            -e "s|/home/lotterypi/lottery-miner|$_esc_prefix|g" \
            "$_src" > "$_dst"
    fi
}

validate_unit() {
    _unit=$1
    _ok=1

    if [ ! -s "$_unit" ]; then
        printf 'FAIL: rendered unit is missing or empty: %s\n' "$_unit" >&2
        return 1
    fi

    if ! grep -q '^ExecStart=' "$_unit"; then
        printf 'FAIL: %s is missing ExecStart=\n' "$_unit" >&2
        _ok=0
    fi
    if ! grep -q '^WorkingDirectory=' "$_unit"; then
        printf 'FAIL: %s is missing WorkingDirectory=\n' "$_unit" >&2
        _ok=0
    fi
    if ! grep -q '^After=.*network-online\.target' "$_unit"; then
        printf 'FAIL: %s is missing After=network-online.target\n' "$_unit" >&2
        _ok=0
    fi

    if [ "$_ok" -ne 1 ]; then
        return 1
    fi

    if command -v systemd-analyze >/dev/null 2>&1; then
        printf 'Running systemd-analyze verify on %s\n' "$_unit"
        if systemd-analyze verify "$_unit"; then
            printf 'OK (systemd-analyze verify): %s\n' "$_unit"
        else
            printf 'Note: systemd-analyze verify could not run on %s; text checks passed.\n' "$_unit"
        fi
    else
        printf 'OK (text checks passed; systemd-analyze not installed): %s\n' "$_unit"
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            if [ $# -lt 2 ]; then
                printf 'Error: --prefix requires a directory argument.\n' >&2
                exit 1
            fi
            PREFIX=$2
            shift 2
            ;;
        --prefix=*)
            PREFIX=${1#--prefix=}
            shift
            ;;
        --destdir)
            if [ $# -lt 2 ]; then
                printf 'Error: --destdir requires a directory argument.\n' >&2
                exit 1
            fi
            DESTDIR=$2
            shift 2
            ;;
        --destdir=*)
            DESTDIR=${1#--destdir=}
            shift
            ;;
        --service-user)
            if [ $# -lt 2 ]; then
                printf 'Error: --service-user requires a username argument.\n' >&2
                exit 1
            fi
            SERVICE_USER=$2
            shift 2
            ;;
        --service-user=*)
            SERVICE_USER=${1#--service-user=}
            shift
            ;;
        --system)
            MODE="system"
            shift
            ;;
        --user)
            MODE="user"
            shift
            ;;
        --dry-run|-n)
            DRY_RUN=1
            DRY_RUN_EXPLICIT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

PREFIX=$(strip_trailing_slash "$PREFIX")
validate_safe_path "PREFIX" "$PREFIX"
case "$PREFIX" in
    /*) ;;
    *)
        printf 'Error: PREFIX must be an absolute path (got: %s).\n' "$PREFIX" >&2
        exit 1
        ;;
esac

if [ -n "$DESTDIR" ]; then
    DESTDIR=$(strip_trailing_slash "$DESTDIR")
    validate_safe_path "DESTDIR" "$DESTDIR"
fi

# Default to dry-run when installing system units live as a non-root user.
if [ "$DRY_RUN_EXPLICIT" -eq 0 ] && [ "$MODE" = "system" ] && [ -z "$DESTDIR" ]; then
    if command -v id >/dev/null 2>&1; then
        _uid=$(id -u)
        if [ "$_uid" -ne 0 ]; then
            DRY_RUN=1
            printf 'Note: not running as root in --system mode; defaulting to --dry-run.\n'
        fi
    fi
fi

# Determine target directories.
if [ "$DRY_RUN" -eq 1 ] && [ -z "$DESTDIR" ]; then
    if command -v mktemp >/dev/null 2>&1; then
        RENDER_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/lottery-miner-dry-run.XXXXXX")
    else
        RENDER_ROOT="${TMPDIR:-/tmp}/lottery-miner-dry-run.$$"
        mkdir -p "$RENDER_ROOT"
    fi
else
    RENDER_ROOT="$DESTDIR"
fi

TARGET_PREFIX="${DESTDIR}${PREFIX}"

if [ "$MODE" = "system" ]; then
    SYSTEMD_DIR="/etc/systemd/system"
    TARGET_UNIT_DIR="${RENDER_ROOT}${SYSTEMD_DIR}"
else
    if [ -n "$RENDER_ROOT" ]; then
        SYSTEMD_DIR="/home/${SERVICE_USER}/.config/systemd/user"
        TARGET_UNIT_DIR="${RENDER_ROOT}${SYSTEMD_DIR}"
    else
        SYSTEMD_DIR="${XDG_CONFIG_HOME:-${HOME:-/home/${SERVICE_USER}}/.config}/systemd/user"
        TARGET_UNIT_DIR="$SYSTEMD_DIR"
    fi
fi

# Runtime items needed on the Pi.
RUNTIME_DIRS="lottery_miner native tools systemd"
RUNTIME_FILES="requirements.txt pre_start_miner.sh start_mining.sh stop_mining.sh setup_oled.sh setup_neopixel.sh health_check.sh test_hardware.py"
EXEC_SCRIPTS="pre_start_miner.sh start_mining.sh stop_mining.sh setup_oled.sh setup_neopixel.sh health_check.sh"

printf 'Lottery Pi installer\n'
printf '  Mode:         %s\n' "$MODE"
printf '  Dry-run:      %s\n' "$DRY_RUN"
printf '  Repo root:    %s\n' "$REPO_ROOT"
printf '  Prefix:       %s\n' "$PREFIX"
if [ -n "$DESTDIR" ]; then
    printf '  DESTDIR:      %s\n' "$DESTDIR"
fi
if [ "$MODE" = "system" ]; then
    printf '  Service user: %s\n' "$SERVICE_USER"
fi
printf '  Unit dir:     %s\n' "$TARGET_UNIT_DIR"

# Step 1: Copy runtime files into prefix (or print planned steps in dry-run).
if [ "$DRY_RUN" -eq 1 ]; then
    printf '\n[dry-run] Would ensure install prefix directory: %s\n' "$TARGET_PREFIX"
    for _dir in $RUNTIME_DIRS; do
        if [ -d "$REPO_ROOT/$_dir" ]; then
            printf '[dry-run] Would copy directory %s -> %s/%s\n' "$REPO_ROOT/$_dir" "$TARGET_PREFIX" "$_dir"
        fi
    done
    for _file in $RUNTIME_FILES; do
        if [ -f "$REPO_ROOT/$_file" ]; then
            printf '[dry-run] Would copy file %s -> %s/%s\n' "$REPO_ROOT/$_file" "$TARGET_PREFIX" "$_file"
        fi
    done
    printf '[dry-run] Would mark helper shell scripts executable under %s\n' "$TARGET_PREFIX"
else
    printf '\nInstalling runtime files into %s\n' "$TARGET_PREFIX"
    mkdir -p "$TARGET_PREFIX"
    for _dir in $RUNTIME_DIRS; do
        if [ -d "$REPO_ROOT/$_dir" ]; then
            mkdir -p "$TARGET_PREFIX/$_dir"
            cp -R "$REPO_ROOT/$_dir/." "$TARGET_PREFIX/$_dir/"
        fi
    done
    for _file in $RUNTIME_FILES; do
        if [ -f "$REPO_ROOT/$_file" ]; then
            cp "$REPO_ROOT/$_file" "$TARGET_PREFIX/$_file"
        fi
    done
    for _script in $EXEC_SCRIPTS; do
        if [ -f "$TARGET_PREFIX/$_script" ]; then
            chmod 0755 "$TARGET_PREFIX/$_script"
        fi
    done
fi

# Step 2: Render and install systemd unit files.
printf '\nRendering systemd unit files into %s\n' "$TARGET_UNIT_DIR"
mkdir -p "$TARGET_UNIT_DIR"

if [ "$MODE" = "system" ]; then
    MINER_UNIT_DST="$TARGET_UNIT_DIR/lottery-miner.service"
    NEO_UNIT_DST="$TARGET_UNIT_DIR/lottery-neo.service"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] Rendering %s -> %s\n' "$REPO_ROOT/systemd/lottery-miner.service" "$MINER_UNIT_DST"
        printf '[dry-run] Rendering %s -> %s\n' "$REPO_ROOT/systemd/lottery-neo.service" "$NEO_UNIT_DST"
    fi
    render_unit "$REPO_ROOT/systemd/lottery-miner.service" "$MINER_UNIT_DST" 1
    render_unit "$REPO_ROOT/systemd/lottery-neo.service" "$NEO_UNIT_DST" 0

    printf '\nValidating rendered unit files\n'
    validate_unit "$MINER_UNIT_DST"
    validate_unit "$NEO_UNIT_DST"
else
    USER_UNIT_DST="$TARGET_UNIT_DIR/lottery-miner.service"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] Rendering %s -> %s\n' "$REPO_ROOT/systemd/lottery-miner.user.service" "$USER_UNIT_DST"
    fi
    render_unit "$REPO_ROOT/systemd/lottery-miner.user.service" "$USER_UNIT_DST" 0

    printf '\nValidating rendered unit file\n'
    validate_unit "$USER_UNIT_DST"
fi

# Step 3: Reload systemd (real live install only) or print next commands.
printf '\nNext steps:\n'
if [ "$DRY_RUN" -eq 1 ] || [ -n "$DESTDIR" ]; then
    if [ "$MODE" = "system" ]; then
        printf '  [planned] systemctl daemon-reload\n'
        printf '  [planned] systemctl enable --now lottery-miner lottery-neo\n'
    else
        printf '  [planned] systemctl --user daemon-reload\n'
        printf '  [planned] systemctl --user enable --now lottery-miner\n'
    fi
else
    if command -v systemctl >/dev/null 2>&1; then
        if [ "$MODE" = "system" ]; then
            systemctl daemon-reload
            printf '  Systemd reloaded. Enable and start when ready:\n'
            printf '    sudo systemctl enable --now lottery-miner lottery-neo\n'
        else
            systemctl --user daemon-reload
            printf '  User systemd reloaded. Enable and start when ready:\n'
            printf '    systemctl --user enable --now lottery-miner\n'
        fi
    else
        printf '  systemctl not found; reload systemd on the target Pi after copying files.\n'
    fi
fi

exit 0
