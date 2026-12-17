#!/bin/sh
# Public bootstrap TEMPLATE. Replace URL and digest only in a reviewed
# release pipeline. Unconfigured source intentionally fails closed.
#
# Intended post-publication user experience:
#   curl -fsSL OFFICIAL_INSTALL_URL | sh
#
# This installs only the generic setup wizard, not a privileged server.
set -eu
umask 077

VERSION='0.9.0rc1'
WHEEL_NAME='infra_mcp-0.9.0rc1-py3-none-any.whl'
WHEEL_URL='@INFRA_MCP_SETUP_WHEEL_URL@'
WHEEL_SHA256='@INFRA_MCP_SETUP_WHEEL_SHA256@'

die() { printf 'Infra MCP: %s\n' "$1" >&2; exit 1; }
case "$WHEEL_URL" in https://*) : ;; *) die 'Unconfigured bootstrap: release URL missing' ;; esac
printf '%s' "$WHEEL_SHA256" | grep -Eq '^[0-9a-f]{64}$' ||
  die 'Unconfigured bootstrap: pinned SHA-256 missing'
[ "$(id -u)" -ne 0 ] ||
  die 'Run as a normal user. Privileged activation is a separate owner action'
[ -r /dev/tty ] || die 'An interactive terminal is required'
command -v python3 >/dev/null 2>&1 || die 'Python 3.11+ is required'
command -v curl >/dev/null 2>&1 || die 'curl is required'
python3 -c 'import sys; assert sys.version_info >= (3, 11)' ||
  die 'Python 3.11+ is required'

base="$HOME/.local/share/infra-mcp-setup"
install="$base/$VERSION"
[ ! -e "$install" ] && [ ! -L "$install" ] ||
  die 'This pinned wizard version is already installed; run its setup command instead'
[ ! -L "$base" ] || die 'Install directory cannot be a symlink'
mkdir -p "$base"
chmod 700 "$base"
scratch=$(mktemp -d)
cleanup(){ rm -rf "$scratch"; }
trap cleanup EXIT HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$WHEEL_URL" \
  -o "$scratch/$WHEEL_NAME"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$scratch/$WHEEL_NAME" | cut -d ' ' -f 1)
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$scratch/$WHEEL_NAME" | cut -d ' ' -f 1)
else
  die 'A SHA-256 verifier is required'
fi
[ "$actual" = "$WHEEL_SHA256" ] || die 'Downloaded wheel SHA-256 mismatch'
python3 -m venv "$install" || die 'Unable to create an isolated Python venv'
if ! "$install/bin/python" -m pip install --quiet --no-index --no-deps \
  --no-cache-dir "$scratch/$WHEEL_NAME"; then
  rm -rf "$install"
  die 'Verified wheel installation failed'
fi
"$install/bin/python" -c 'import infra_mcp.setup_wizard' ||
  die 'Installed wizard import failed'
printf 'Infra MCP Setup %s — verified wheel installed\n' "$VERSION"
# Keep the installation script stream untouched when invoked as curl | sh.
# The wizard obtains all questions and secrets from the user's real terminal.
"$install/bin/python" -m infra_mcp.setup_wizard </dev/tty
