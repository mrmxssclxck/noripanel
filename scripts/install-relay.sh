#!/usr/bin/env bash
# Installs a lightweight NoriPanel entry relay (TCP+UDP transparent forwarder) on a VPS without the panel.
# Usage: sudo bash install-relay.sh --target <exit-vps> --ports 8443,2053,9443 [--binary /path/to/nori] [--listen 0.0.0.0]
set -euo pipefail

TARGET=""
PORTS=""
BINARY=""
LISTEN="0.0.0.0"
REPO="${NORI_REPO:-mrmxssclxck/noripanel}"

usage() {
  cat <<'EOF'
NoriPanel entry relay installer (RU VPS without panel)

Options:
  --target HOST      exit VPS with NoriPanel (IP or domain, required)
  --ports LIST       comma-separated ports to forward TCP+UDP (required)
  --listen ADDR      listen address (default 0.0.0.0)
  --binary PATH      use an existing nori binary (default: ./nori-linux-<arch>, ./nori or GitHub Releases)
  -h, --help         show this help
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --ports) PORTS="${2:-}"; shift 2 ;;
    --listen) LISTEN="${2:-}"; shift 2 ;;
    --binary) BINARY="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "run as root: sudo bash install-relay.sh"
[[ "$(uname -s)" == "Linux" ]] || die "Linux only"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
[[ -n "$TARGET" ]] || die "--target is required"
[[ -n "$PORTS" ]] || die "--ports is required (e.g. 8443,2053,9443)"

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "$BINARY" ]]; then
  for cand in "$SCRIPT_DIR/nori-linux-$ARCH" "$SCRIPT_DIR/nori" "$PWD/nori-linux-$ARCH" "$PWD/nori"; do
    if [[ -f "$cand" ]]; then BINARY="$cand"; break; fi
  done
fi

TMP_BIN=""
if [[ -z "$BINARY" ]]; then
  command -v curl >/dev/null 2>&1 || die "curl is required (or pass --binary PATH)"
  URL="https://github.com/$REPO/releases/latest/download/nori-linux-$ARCH"
  TMP_BIN="$(mktemp /tmp/nori-relay.XXXXXX)"
  log "Downloading $URL"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    curl -fL --retry 3 -H "Authorization: Bearer $GITHUB_TOKEN" -o "$TMP_BIN" "$URL" || die "download failed"
  else
    curl -fL --retry 3 -o "$TMP_BIN" "$URL" || die "download failed; pass --binary PATH"
  fi
  BINARY="$TMP_BIN"
fi
[[ -f "$BINARY" ]] || die "binary not found: $BINARY"
chmod +x "$BINARY"

log "Installing /usr/local/bin/nori"
install -m 0755 "$BINARY" /usr/local/bin/nori
[[ -n "$TMP_BIN" ]] && rm -f "$TMP_BIN"
/usr/local/bin/nori version >/dev/null || die "installed binary does not run"

log "Creating nori-relay.service"
cat >/etc/systemd/system/nori-relay.service <<EOF
[Unit]
Description=NoriPanel entry relay (TCP+UDP forwarder)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nori relay --target $TARGET --ports $PORTS --listen $LISTEN
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable nori-relay >/dev/null
systemctl restart nori-relay
sleep 1
systemctl is-active --quiet nori-relay || die "nori-relay failed to start: journalctl -u nori-relay -n 50"
log "Entry relay active: ports $PORTS (TCP+UDP) → $TARGET"
