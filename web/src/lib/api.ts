export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return "Неизвестная ошибка";
}

export type User = {
  username: string;
  totp_enabled: boolean;
  must_change_password: boolean;
};

export type NextResponse =
  | { next: "done"; user: User }
  | { next: "change_password" | "2fa"; token: string };

export type Core = {
  name: string;
  installed: boolean;
  version: string;
  backup_version?: string;
  running: boolean;
  pid: number;
  restarts: number;
  last_error?: string;
};

export type CoreVersion = {
  version: string;
  prerelease?: boolean;
  published_at?: string;
};

export type XrayStatus = {
  installed: boolean;
  version: string;
  running: boolean;
  pid: number;
  restarts: number;
  last_error?: string;
  active_users: number;
  last_collect_at?: string;
  last_collect_error?: string;
};

export type ServerStatus = {
  version: string;
  hostname: string;
  os: string;
  uptime_seconds: number;
  users: number;
  traffic_total: number;
  service: string;
  xray: XrayStatus;
};

export type Inbound = {
  id: number;
  name: string;
  protocol: string;
  port: number;
  enabled: boolean;
  flow?: string;
  sni?: string;
  dest?: string;
  path?: string;
  domain?: string;
  method?: string;
  transport?: string;
  address?: string;
  cdn_host?: string;
  cdn_port?: number;
  traffic_up: number;
  traffic_down: number;
  created_at: string;
  updated_at: string;
};

export type InboundInput = {
  name: string;
  protocol: string;
  port: number;
  sni?: string;
  dest?: string;
  path?: string;
  domain?: string;
  service_name?: string;
  method?: string;
  flow?: string;
  up_mbps?: number;
  down_mbps?: number;
  congestion?: string;
  transport?: string;
  address?: string;
  cdn_host?: string;
  cdn_port?: number;
};

export type Group = {
  id: number;
  name: string;
  description: string;
  users: number;
  created_at: string;
};

export type ClientUser = {
  id: number;
  name: string;
  enabled: boolean;
  active: boolean;
  expire_at: string | null;
  traffic_limit: number;
  traffic_used: number;
  reset_monthly: boolean;
  device_limit: number;
  group_id: number | null;
  created_at: string;
  updated_at: string;
};

export type ClientUserInput = {
  name: string;
  expire_at?: string;
  traffic_limit?: number;
  reset_monthly?: boolean;
  device_limit?: number;
  group_id?: number;
};

export type ClientUserUpdate = {
  name?: string;
  enabled?: boolean;
  expire_at?: string;
  remove_expiry?: boolean;
  traffic_limit?: number;
  reset_monthly?: boolean;
  device_limit?: number;
  group_id?: number;
  remove_group?: boolean;
};

export type CheckResult = {
  id: number;
  kind: string;
  target: string;
  ok: boolean;
  detail: string;
  checked_at: string;
};

export type SystemMetrics = {
  hostname: string;
  os: string;
  cpu_cores: number;
  cpu_percent: number;
  load1: number;
  mem_total: number;
  mem_used: number;
  disk_total: number;
  disk_used: number;
  net_rx_rate: number;
  net_tx_rate: number;
  uptime_seconds: number;
};

export type UpdateInfo = {
  current: string;
  latest: string;
  available: boolean;
  no_release?: boolean;
  updated?: boolean;
  restarting?: boolean;
};

export type TelegramConfig = {
  enabled: boolean;
  token: string;
  chat_ids: string[];
};

export type SubscriptionSettings = {
  server_address: string;
  country_code: string;
  country_flag: string;
};

export type CascadeSettings = {
  entry_host: string;
  entry_ssh_user: string;
  entry_ssh_port: number;
  target_host: string;
  ports: number[];
  ssh: boolean;
  ssh_user: string;
  ssh_port: number;
  ssh_key: string;
  agent_addr: string;
  relay_cmd?: string;
  setup_cmd?: string;
};

export type CascadePortStatus = {
  port: number;
  protocol: "tcp" | "udp";
  checked: boolean;
  ok: boolean;
  latency_ms?: number;
};

export type CascadeStatus = {
  configured: boolean;
  entry_host: string;
  entry_ssh_port: number;
  target_host: string;
  ssh: boolean;
  active: boolean;
  ssh_connections: number;
  agent_listening: boolean;
  agent_addr: string;
  ports: CascadePortStatus[];
  checked_at: string;
};

export type CascadeInput = {
  entry_host: string;
  entry_ssh_user: string;
  entry_ssh_port: number;
  ssh: boolean;
  ssh_user: string;
  ssh_port: number;
  ssh_key: string;
};

export type CascadeProvisionInput = CascadeInput & { password: string };

export type UserLink = {
  node_id: number;
  name: string;
  protocol: string;
  host: string;
  port: number;
  uri: string;
  qr: string;
  mihomo?: string;
};

export type UserLinksView = {
  user_id: number;
  user_name: string;
  active: boolean;
  subscription_path: string;
  subscription_url: string;
  subscription_qr?: string;
  links: UserLink[];
};

export type Cert = {
  id: number;
  domain: string;
  email: string;
  self_signed: boolean;
  cert_path: string;
  key_path: string;
  expires_at: string | null;
  created_at: string;
  needs_renewal: boolean;
};

export type CertInput = {
  domain: string;
  email?: string;
  self_signed?: boolean;
  fallback?: boolean;
};

type RequestOptions = {
  method?: string;
  body?: unknown;
  token?: string;
};

function apiUrl(path: string): string {
  if (!path.startsWith("/api/")) return path;
  // Derive the base from location.pathname (never document.baseURI): the dashboard
  // stores navigation sections in location.hash, and baseURI would include "#section".
  const base = window.location.pathname.replace(/\/$/, "");
  return `${base}${path}`;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.token) headers["Authorization"] = `Bearer ${options.token}`;
  const res = await fetch(apiUrl(path), {
    method: options.method ?? "GET",
    headers,
    credentials: "include",
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(res.status, (data as { error?: string }).error ?? `Ошибка ${res.status}`);
  }
  return data as T;
}

export const api = {
  me: () => request<{ user: User }>("/api/auth/me"),
  login: (username: string, password: string) =>
    request<NextResponse>("/api/auth/login", { method: "POST", body: { username, password } }),
  twoFactor: (token: string, code: string) =>
    request<NextResponse>("/api/auth/2fa", { method: "POST", body: { token, code } }),
  changePassword: (token: string | undefined, current_password: string, new_password: string) =>
    request<NextResponse>("/api/auth/change-password", {
      method: "POST",
      body: { current_password, new_password },
      token,
    }),
  logout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  status: () => request<ServerStatus>("/api/status"),
  totpSetup: () => request<{ otpauth_url: string; qr: string }>("/api/auth/totp/setup", { method: "POST" }),
  totpEnable: (code: string) =>
    request<{ backup_codes: string[] }>("/api/auth/totp/enable", { method: "POST", body: { code } }),
  totpDisable: (password: string) =>
    request<{ ok: boolean }>("/api/auth/totp/disable", { method: "POST", body: { password } }),

  system: () => request<SystemMetrics>("/api/system"),
  checks: () => request<{ checks: CheckResult[] }>("/api/checks"),
  runChecks: () => request<{ checks: CheckResult[] }>("/api/checks/run", { method: "POST" }),
  clearChecks: () => request<{ ok: boolean }>("/api/checks", { method: "DELETE" }),
  routingSettings: () =>
    request<{ block_private_ips: boolean; block_ads: boolean; direct_geoip: string }>("/api/settings/routing"),
  saveRoutingSettings: (body: { block_private_ips: boolean; block_ads: boolean; direct_geoip: string }) =>
    request<{ block_private_ips: boolean; block_ads: boolean; direct_geoip: string }>("/api/settings/routing", {
      method: "PUT",
      body,
    }),
  stubSettings: () => request<{ html: string; custom: boolean }>("/api/settings/stub"),
  saveStubSettings: (html: string) =>
    request<{ html: string; custom: boolean }>("/api/settings/stub", { method: "PUT", body: { html } }),
  groups: () => request<{ groups: Group[] }>("/api/groups"),
  createGroup: (name: string, description = "") =>
    request<{ group: Group }>("/api/groups", { method: "POST", body: { name, description } }),
  deleteGroup: (id: number) => request<{ ok: boolean }>(`/api/groups/${id}`, { method: "DELETE" }),
  updateCheck: () => request<UpdateInfo>("/api/update"),
  updateApply: () => request<UpdateInfo>("/api/update", { method: "POST" }),
  cores: () => request<{ cores: Core[] }>("/api/cores"),
  coreVersions: (name: string) => request<{ versions: CoreVersion[] }>(`/api/cores/${name}/versions`),
  installCore: (name: string, version?: string) =>
    request<{ installed: { name: string; version: string } }>(
      `/api/cores/${name}/install${version ? `?version=${encodeURIComponent(version)}` : ""}`,
      { method: "POST" },
    ),
  rollbackCore: (name: string) =>
    request<{ installed: { name: string; version: string } }>(`/api/cores/${name}/rollback`, { method: "POST" }),
  applyXray: () => request<{ xray: XrayStatus }>("/api/xray/apply", { method: "POST" }),

  inbounds: () => request<{ inbounds: Inbound[] }>("/api/inbounds"),
  createInbound: (body: InboundInput) => request<{ inbound: Inbound }>("/api/inbounds", { method: "POST", body }),
  updateInbound: (id: number, body: { name?: string; port?: number; enabled?: boolean }) =>
    request<{ inbound: Inbound }>(`/api/inbounds/${id}`, { method: "PATCH", body }),
  deleteInbound: (id: number) => request<{ ok: boolean }>(`/api/inbounds/${id}`, { method: "DELETE" }),

  users: () => request<{ users: ClientUser[] }>("/api/users"),
  createUser: (body: ClientUserInput) => request<{ user: ClientUser }>("/api/users", { method: "POST", body }),
  updateUser: (id: number, body: ClientUserUpdate) =>
    request<{ user: ClientUser }>(`/api/users/${id}`, { method: "PATCH", body }),
  deleteUser: (id: number) => request<{ ok: boolean }>(`/api/users/${id}`, { method: "DELETE" }),
  userLinks: (id: number) => request<UserLinksView>(`/api/users/${id}/links`),
  userConfigUrl: (id: number, nodeId: number, format?: string) => {
    const base = window.location.pathname.replace(/\/$/, "");
    return `${base}/api/users/${id}/config/${nodeId}${format ? `?format=${encodeURIComponent(format)}` : ""}`;
  },
  resetUserTraffic: (id: number) =>
    request<{ user: ClientUser }>(`/api/users/${id}/reset-traffic`, { method: "POST" }),
  telegramSettings: () => request<TelegramConfig>("/api/settings/telegram"),
  saveTelegramSettings: (body: TelegramConfig) =>
    request<TelegramConfig>("/api/settings/telegram", { method: "PUT", body }),
  testTelegram: () => request<{ ok: boolean }>("/api/settings/telegram/test", { method: "POST" }),
  subscriptionSettings: () => request<SubscriptionSettings>("/api/settings/subscription"),
  saveSubscriptionSettings: (server_address: string, country_code?: string) =>
    request<SubscriptionSettings>("/api/settings/subscription", {
      method: "PUT",
      body: country_code === undefined ? { server_address } : { server_address, country_code },
    }),
  cascadeSettings: () => request<CascadeSettings>("/api/settings/cascade"),
  cascadeStatus: () => request<CascadeStatus>("/api/cascade/status"),
  saveCascadeSettings: (body: CascadeInput) =>
    request<CascadeSettings>("/api/settings/cascade", { method: "PUT", body }),
  provisionCascade: (body: CascadeProvisionInput) =>
    request<CascadeSettings>("/api/settings/cascade/provision", { method: "POST", body }),

  certs: () => request<{ certs: Cert[] }>("/api/certs"),
  issueCert: (body: CertInput) => request<{ cert: Cert }>("/api/certs", { method: "POST", body }),
  deleteCert: (id: number) => request<{ ok: boolean }>(`/api/certs/${id}`, { method: "DELETE" }),
  renewCerts: () => request<{ renewed: number }>("/api/certs/renew", { method: "POST" }),

  panelHTTPS: () => request<{ enabled: boolean; domain: string }>("/api/https"),
  setPanelHTTPS: (domain: string) =>
    request<{ enabled: boolean; domain: string; restart_required?: boolean }>("/api/https", {
      method: "POST",
      body: { domain },
    }),
  disablePanelHTTPS: () => request<{ enabled: boolean; domain: string }>("/api/https", { method: "DELETE" }),
};
