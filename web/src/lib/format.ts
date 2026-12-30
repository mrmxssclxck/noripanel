export function formatBytes(bytes: number): string {
  if (!bytes) return "0 Б";
  const units = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** i;
  return `${value.toFixed(i === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[i]}`;
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("ru-RU", { year: "numeric", month: "2-digit", day: "2-digit" });
}

export const PROTOCOL_LABELS: Record<string, string> = {
  "vless-reality": "VLESS + REALITY",
  "vless-xhttp-reality": "VLESS + XHTTP + REALITY",
  "vless-xhttp-tls": "VLESS + XHTTP + TLS (CDN)",
  "vless-ws-tls": "VLESS + WS + TLS",
  "trojan-grpc-tls": "Trojan + gRPC + TLS",
  "vmess-ws-tls": "VMess + WS + TLS",
  "tuic-v5": "TUIC v5 (UDP)",
  "hysteria2": "Hysteria 2 (UDP)",
  naive: "NaiveProxy (HTTP/2 + TLS)",
  masque: "MASQUE (CONNECT-IP)",
  "shadowsocks-2022": "Shadowsocks 2022",
  mtproto: "MTProto (mtg, Telegram)",
  mieru: "Mieru (mita)",
  amneziawg: "AmneziaWG",
  "amneziawg-3.1": "AmneziaWG 3.1",
};
