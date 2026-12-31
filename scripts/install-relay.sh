#!/usr/bin/env bash
# Installs a lightweight NoriPanel entry relay (TCP+UDP transparent forwarder) on a VPS without the panel.
# Usage: sudo bash install-relay.sh --ssh root@exit-vps --ports 8443,2053,9443 [--ssh-key PATH] [--ssh-password PW]
#        (password is asked interactively if the key is not authorized yet; then an ed25519 key is generated automatically)
#        or direct mode: sudo bash install-relay.sh --target exit-vps --ports 8443,2053,9443
set -euo pipefail

TARGET=""
SSH_TARGET=""
SSH_KEY=""
SSH_PASSWORD="${NORI_RELAY_SSH_PASSWORD:-}"
SSH_KNOWN_HOSTS="/root/.ssh/known_hosts"
PORTS=""
BINARY=""
LISTEN="0.0.0.0"
REPO="${NORI_REPO:-mrmxssclxck/noripanel}"

usage() {
  cat <<'EOF'
NoriPanel entry relay installer (RU VPS without panel)

Options:
  --ssh USER@HOST[:PORT]  connect to exit VPS through an SSH tunnel (recommended)
  --ssh-key PATH          SSH private key for --ssh (default: /root/.ssh/id_ed25519_relay)
  --ssh-password PW       one-time SSH password for the exit VPS (or enter interactively / NORI_RELAY_SSH_PASSWORD)
  --ssh-known-hosts PATH  SSH known_hosts file (default: /root/.ssh/known_hosts)
  --target HOST           direct mode without SSH: exit VPS (IP or domain)
  --ports LIST            comma-separated ports to forward TCP+UDP (required)
  --listen ADDR           listen address (default 0.0.0.0)
  --binary PATH           use an existing nori binary (default: ./nori-linux-<arch>, ./nori or GitHub Releases)
  -h, --help              show this help
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --ssh) SSH_TARGET="${2:-}"; shift 2 ;;
    --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
    --ssh-password) SSH_PASSWORD="${2:-}"; shift 2 ;;
    --ssh-known-hosts) SSH_KNOWN_HOSTS="${2:-}"; shift 2 ;;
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
[[ -n "$SSH_TARGET" || -n "$TARGET" ]] || die "--ssh USER@HOST (recommended) or --target HOST is required"
[[ -n "$PORTS" ]] || die "--ports is required (e.g. 8443,2053,9443)"
if [[ -n "$SSH_TARGET" ]]; then
  [[ -n "$SSH_KEY" ]] || SSH_KEY="/root/.ssh/id_ed25519_relay"
  mkdir -p "$(dirname "$SSH_KNOWN_HOSTS")" "$(dirname "$SSH_KEY")"
  chmod 700 "$(dirname "$SSH_KNOWN_HOSTS")" "$(dirname "$SSH_KEY")"
  SSH_OPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$SSH_KNOWN_HOSTS" -o ConnectTimeout=15)
  ssh_key_works() {
    ssh -i "$SSH_KEY" -o BatchMode=yes "${SSH_OPTS[@]}" "$SSH_TARGET" true >/dev/null 2>&1
  }
  if [[ ! -f "$SSH_KEY" ]]; then
    log "Generating SSH key $SSH_KEY"
    mkdir -p "$(dirname "$SSH_KEY")"
    chmod 700 "$(dirname "$SSH_KEY")"
    ssh-keygen -t ed25519 -f "$SSH_KEY" -N "" -C "nori-relay" >/dev/null
  fi
  chmod 600 "$SSH_KEY"
  if ! ssh_key_works; then
    if [[ -z "$SSH_PASSWORD" ]]; then
      if [[ -t 0 ]]; then
        read -rsp "SSH password for $SSH_TARGET (used once to add the key, not stored): " SSH_PASSWORD
        echo
      else
        die "SSH key is not authorized on $SSH_TARGET; pass --ssh-password, set NORI_RELAY_SSH_PASSWORD or run interactively"
      fi
    fi
    [[ -n "$SSH_PASSWORD" ]] || die "empty SSH password"
    ASKPASS="$(mktemp /tmp/nori-askpass.XXXXXX)"
    cleanup_askpass() { rm -f "$ASKPASS"; }
    trap cleanup_askpass EXIT
    printf '#!/bin/sh\nprintf "%%s\\n" "$NORI_SSH_PASS"\n' >"$ASKPASS"
    chmod 700 "$ASKPASS"
    PUBKEY="$(cat "$SSH_KEY.pub")"
    log "Authorizing SSH key on $SSH_TARGET using password"
    if ! NORI_SSH_PASS="$SSH_PASSWORD" SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
      ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$SSH_KNOWN_HOSTS" -o ConnectTimeout=15 "$SSH_TARGET" \
        "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; grep -qxF '$PUBKEY' ~/.ssh/authorized_keys || printf '%s\\n' '$PUBKEY' >> ~/.ssh/authorized_keys"; then
      cleanup_askpass
      trap - EXIT
      die "failed to authorize SSH key on $SSH_TARGET (check password/SSH access)"
    fi
    cleanup_askpass
    trap - EXIT
    unset SSH_PASSWORD
    ssh_key_works || die "SSH key login to $SSH_TARGET failed after authorization"
    log "SSH key installed on $SSH_TARGET; password is no longer needed"
  fi
  RELAY_ARGS="relay --ssh $SSH_TARGET --ports $PORTS --listen $LISTEN --ssh-key $SSH_KEY --ssh-known-hosts $SSH_KNOWN_HOSTS"
else
  RELAY_ARGS="relay --target $TARGET --ports $PORTS --listen $LISTEN"
fi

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
ExecStart=/usr/local/bin/nori $RELAY_ARGS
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
if [[ -n "$SSH_TARGET" ]]; then
  log "Entry relay active: ports $PORTS (TCP+UDP) via SSH → $SSH_TARGET"
else
  log "Entry relay active: ports $PORTS (TCP+UDP) → $TARGET"
fi
