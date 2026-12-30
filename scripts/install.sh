#!/usr/bin/env bash
# NoriPanel installer for Debian/Ubuntu/AlmaLinux (amd64/arm64).
# Usage: sudo bash install.sh [--binary /path/to/nori] [--repo owner/repo] [--version 0.1.0]
#                             [--listen 127.0.0.1:8080] [--no-bbr] [--no-firewall] [--no-xray]
set -euo pipefail

REPO="${NORI_REPO:-mrmxssclxck/noripanel}"
VERSION="${NORI_VERSION:-}"
BINARY=""
ENABLE_BBR=1
SKIP_FIREWALL=0
INSTALL_XRAY=1
PANEL_LISTEN="127.0.0.1:8080"

usage() {
  cat <<'EOF'
NoriPanel installer

Options:
  --binary PATH      use an existing nori binary (default: ./nori-linux-<arch>, ./nori or GitHub Releases)
  --repo OWNER/REPO  GitHub repository for downloads (default: mrmxssclxck/noripanel or $NORI_REPO)
  --version X.Y.Z    release version to download from GitHub (default: latest)
  --listen ADDR      initial panel listen address (default: 127.0.0.1:8080)
  --no-bbr           do not enable TCP BBR
  --no-firewall      do not touch ufw/firewalld
  --no-xray          do not install the Xray core automatically
  -h, --help         show this help
EOF
}

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
# fetch wraps curl and adds GITHUB_TOKEN when downloading from a private repository.
fetch() {
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    curl -H "Authorization: Bearer $GITHUB_TOKEN" "$@"
  else
    curl "$@"
  fi
}
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --listen) PANEL_LISTEN="${2:-}"; shift 2 ;;
    --no-bbr) ENABLE_BBR=0; shift ;;
    --no-firewall) SKIP_FIREWALL=1; shift ;;
    --no-xray) INSTALL_XRAY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "run as root: sudo bash install.sh"
[[ "$(uname -s)" == "Linux" ]] || die "Linux only"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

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
  command -v curl >/dev/null 2>&1 || die "curl is required for downloading nori (or pass --binary PATH)"
  if [[ -n "$VERSION" ]]; then
    BASE_URL="https://github.com/$REPO/releases/download/v${VERSION#v}"
  else
    BASE_URL="https://github.com/$REPO/releases/latest/download"
  fi
  URL="$BASE_URL/nori-linux-$ARCH"
  TMP_BIN="$(mktemp /tmp/nori.XXXXXX)"
  log "Downloading $URL"
  fetch -fL --retry 3 -o "$TMP_BIN" "$URL" || die "download failed; for a private repo pass GITHUB_TOKEN=... or copy nori-linux-$ARCH to this server and pass --binary PATH"
  if command -v sha256sum >/dev/null 2>&1; then
    TMP_SUMS="$(mktemp /tmp/nori-sums.XXXXXX)"
    if fetch -fsSL --retry 3 -o "$TMP_SUMS" "$BASE_URL/SHA256SUMS"; then
      WANT_SUM="$(awk -v f="nori-linux-$ARCH" '$2==f || $2=="*"f {print $1; exit}' "$TMP_SUMS")"
      GOT_SUM="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
      rm -f "$TMP_SUMS"
      if [[ -z "$WANT_SUM" || "$WANT_SUM" != "$GOT_SUM" ]]; then
        rm -f "$TMP_BIN"
        die "SHA256 mismatch for nori-linux-$ARCH (got $GOT_SUM, expected ${WANT_SUM:-missing})"
      fi
      log "SHA256 checksum verified"
    else
      rm -f "$TMP_SUMS"
      warn "SHA256SUMS is not available for this release; skipping checksum verification"
    fi
  else
    warn "sha256sum not found; skipping checksum verification"
  fi
  BINARY="$TMP_BIN"
fi
[[ -f "$BINARY" ]] || die "binary not found: $BINARY"
chmod +x "$BINARY"

log "Installing /usr/local/bin/nori"
install -m 0755 "$BINARY" /usr/local/bin/nori
if [[ -n "$TMP_BIN" ]]; then rm -f "$TMP_BIN"; fi
/usr/local/bin/nori version >/dev/null || die "the installed binary does not run on this system"

log "Creating directories (/etc/nori, /var/lib/nori)"
install -d -m 0700 /etc/nori
install -d -m 0755 /var/lib/nori /var/lib/nori/bin
install -d -m 0700 /var/lib/nori/logs

if [[ ! -f /etc/default/nori ]]; then
  cat >/etc/default/nori <<EOF
# Extra arguments for "nori serve" (systemd expands \$SERVE_ARGS as separate words).
# HTTPS panel example (after: nori https enable <domain|IP>):
#   SERVE_ARGS=--listen 0.0.0.0:443 --http-redirect :80
SERVE_ARGS=--listen $PANEL_LISTEN
EOF
  chmod 0600 /etc/default/nori
fi

if [[ "$INSTALL_XRAY" -eq 1 ]]; then
  log "Installing Xray core (binary + geoip.dat/geosite.dat)"
  if NORI_CONFIG_DIR=/etc/nori NORI_BIN_DIR=/var/lib/nori/bin NORI_LOG_DIR=/var/lib/nori/logs \
      /usr/local/bin/nori core install xray --no-apply; then
    log "Xray core installed; nori.service will validate and start it"
  else
    warn "Xray core was not installed automatically (network/GitHub API error?); install it later in the panel or with: nori core install xray"
  fi
fi

log "Installing systemd unit nori.service"
cat >/etc/systemd/system/nori.service <<'EOF'
[Unit]
Description=NoriPanel proxy management panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=NORI_CONFIG_DIR=/etc/nori
Environment=NORI_BIN_DIR=/var/lib/nori/bin
Environment=NORI_LOG_DIR=/var/lib/nori/logs
EnvironmentFile=-/etc/default/nori
ExecStart=/usr/local/bin/nori serve $SERVE_ARGS
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
TimeoutStopSec=25
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable nori >/dev/null
systemctl restart nori

log "Waiting for the panel to initialize the database"
PASSWORD=""
for _ in $(seq 1 40); do
  if OUT="$(/usr/local/bin/nori reset-password admin 2>/dev/null)"; then
    PASSWORD="$(printf '%s\n' "$OUT" | grep -oE '[A-Za-z0-9]{16}' | head -n1 || true)"
    if [[ -n "$PASSWORD" ]]; then break; fi
  fi
  sleep 0.5
done

if [[ "$ENABLE_BBR" -eq 1 ]]; then
  log "Enabling TCP BBR"
  /usr/local/bin/nori bbr enable >/dev/null 2>&1 || warn "BBR was not enabled (kernel may lack tcp_bbr); check: nori bbr status"
fi

if [[ "$SKIP_FIREWALL" -eq 0 ]]; then
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    log "Opening 80/tcp and 443/tcp in ufw"
    ufw allow 80/tcp >/dev/null || true
    ufw allow 443/tcp >/dev/null || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    log "Opening http/https in firewalld"
    firewall-cmd --permanent --add-service=http >/dev/null || true
    firewall-cmd --permanent --add-service=https >/dev/null || true
    firewall-cmd --reload >/dev/null || true
  fi
fi

echo
log "NoriPanel installed"
echo "  Service:  systemctl status nori"
echo "  Logs:     nori log 200   |   journalctl -u nori -f"
echo "  Config:   /etc/nori       Binaries: /var/lib/nori/bin"
echo "  Panel:    http://$PANEL_LISTEN (localhost by default)"
echo
if [[ -n "$PASSWORD" ]]; then
  echo "  Admin login: admin"
  echo "  Password:    $PASSWORD"
  echo "  (you must change this password on first login)"
else
  echo "  Could not reset the admin password automatically; run: nori reset-password admin"
fi
echo
echo "Open the panel through an SSH tunnel:"
echo "  ssh -L 8080:$PANEL_LISTEN -N root@<server-ip>"
echo "  then browse http://127.0.0.1:8080"
echo
echo "Next: configure certificates, inbounds and users in the panel."
if [[ "$INSTALL_XRAY" -eq 0 ]]; then
  echo "Xray core was skipped (--no-xray): install it with: nori core install xray"
fi
echo "Details: docs/INSTALL.md"
