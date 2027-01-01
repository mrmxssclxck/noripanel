import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type ServerStatus, type User } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AdminPasswordForm } from "@/components/admin-password-form";
import { CoreCard } from "@/components/core-card";
import { InboundsCard } from "@/components/inbounds-card";
import { UsersCard } from "@/components/users-card";
import { CertsCard } from "@/components/certs-card";
import { CascadeEntryCard } from "@/components/cascade-entry-card";
import { CascadeStatusCard } from "@/components/cascade-status-card";
import { CdnCard } from "@/components/cdn-card";
import { TelegramCard } from "@/components/telegram-card";
import { SystemCard } from "@/components/system-card";
import { ChecksCard } from "@/components/checks-card";
import { StubCard } from "@/components/stub-card";

function formatUptime(total: number) {
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const parts: string[] = [];
  if (d) parts.push(`${d} д`);
  if (h) parts.push(`${h} ч`);
  if (m) parts.push(`${m} мин`);
  if (!d && !h) parts.push(`${s} с`);
  return parts.join(" ");
}

function formatGB(bytes: number): string {
  const gb = bytes / 1024 ** 3;
  return `${gb.toLocaleString("ru-RU", { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ГБ`;
}

function xrayLine(status: ServerStatus): string {
  const x = status.xray;
  if (!x.installed) return "не установлено";
  if (x.running) return `запущен (pid ${x.pid}, пользователей: ${x.active_users})`;
  return "остановлен";
}

function StatusCard({ tick }: { tick: number }) {
  const [status, setStatus] = useState<ServerStatus | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .status()
      .then((s) => {
        setStatus(s);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const rows: [string, string][] = status
    ? [
        ["Версия", status.version],
        ["Хост", status.hostname],
        ["Платформа", status.os],
        ["Аптайм панели", formatUptime(status.uptime_seconds)],
        ["Пользователей в БД", String(status.users)],
        ["Служба nori", status.service],
        ["Xray", xrayLine(status)],
      ]
    : [];

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Состояние сервера
          <InfoHint title="Состояние сервера">Основные сведения о панели и узле.</InfoHint>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {!status && !error && <p className="text-sm text-muted-foreground">Загрузка…</p>}
        {status && (
          <>
            <div className="mb-4 rounded-[20px] border border-edge bg-glass-2 p-4">
              <div className="text-[11px] font-bold tracking-[0.08em] text-muted-foreground uppercase">
                Весь трафик пользователей
              </div>
              <div className="mt-1.5 font-display text-[24px] leading-none tracking-tight text-foreground">
                {formatGB(status.traffic_total ?? 0)}
              </div>
              <div className="mt-1.5 text-xs text-muted-foreground">
                суммарно по всем пользователям · {formatBytes(status.traffic_total ?? 0)}
              </div>
            </div>
            <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
              {rows.map(([label, value]) => (
                <div key={label} className="space-y-0.5">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="font-medium break-all">{value}</dd>
                </div>
              ))}
            </dl>
          </>
        )}
      </CardContent>
    </Card>
  );
}

const codeSchema = z.object({
  code: z.string().trim().min(6, "Введите код из приложения"),
});
type CodeValues = z.infer<typeof codeSchema>;

function TotpEnableForm({ onEnabled }: { onEnabled: (codes: string[]) => void }) {
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const form = useForm<CodeValues>({ resolver: zodResolver(codeSchema), defaultValues: { code: "" } });

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      const res = await api.totpEnable(values.code);
      onEnabled(res.backup_codes);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  return (
    <form onSubmit={onSubmit} className="space-y-3" noValidate>
      <div className="space-y-2">
        <Label htmlFor="totp-code">Код из приложения</Label>
        <Input id="totp-code" autoComplete="one-time-code" {...form.register("code")} />
        {form.formState.errors.code && (
          <p className="text-sm text-destructive">{form.formState.errors.code.message}</p>
        )}
      </div>
      {error && (
        <Alert variant="destructive">
          <AlertDescription className="text-destructive">{error}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" disabled={submitting}>
        {submitting ? "Проверка…" : "Подтвердить и включить"}
      </Button>
    </form>
  );
}

const disableSchema = z.object({
  password: z.string().min(1, "Введите пароль"),
});
type DisableValues = z.infer<typeof disableSchema>;

function TotpDisableForm({ onDisabled }: { onDisabled: () => void }) {
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const form = useForm<DisableValues>({ resolver: zodResolver(disableSchema), defaultValues: { password: "" } });

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      await api.totpDisable(values.password);
      form.reset();
      onDisabled();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  return (
    <form onSubmit={onSubmit} className="space-y-3" noValidate>
      <div className="space-y-2">
        <Label htmlFor="disable-password">Пароль администратора</Label>
        <Input
          id="disable-password"
          type="password"
          autoComplete="current-password"
          {...form.register("password")}
        />
        {form.formState.errors.password && (
          <p className="text-sm text-destructive">{form.formState.errors.password.message}</p>
        )}
      </div>
      {error && (
        <Alert variant="destructive">
          <AlertDescription className="text-destructive">{error}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" variant="outline" disabled={submitting}>
        {submitting ? "Отключение…" : "Отключить 2FA"}
      </Button>
    </form>
  );
}

type SecurityProps = {
  user: User;
  onUserChange: (user: User) => void;
  onRequireTwoFactor: (token: string) => void;
};

function SecurityCard({ user, onUserChange, onRequireTwoFactor }: SecurityProps) {
  const [setup, setSetup] = useState<{ qr: string; otpauth_url: string } | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const startSetup = async () => {
    setError("");
    setBusy(true);
    try {
      setSetup(await api.totpSetup());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Двухфакторная аутентификация
          <InfoHint title="Двухфакторная аутентификация">
            Защитите вход в панель кодом из приложения-аутентификатора (TOTP). Когда 2FA включена, при входе потребуется
            код из приложения; резервные коды можно использовать один раз.
          </InfoHint>
          <span
            className={
              "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-sans text-[11px] font-semibold " +
              (user.totp_enabled
                ? "border-primary/25 bg-primary/10 text-primary"
                : "border-edge bg-glass-2 text-muted-foreground")
            }
          >
            <span className={"size-1.5 rounded-full " + (user.totp_enabled ? "bg-primary" : "bg-muted-foreground/60")} />
            {user.totp_enabled ? "включена" : "выключена"}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {backupCodes && (
          <Alert>
            <AlertTitle>Резервные коды</AlertTitle>
            <AlertDescription className="w-full space-y-2">
              <p>Сохраните коды в надёжном месте. Каждый код можно использовать один раз.</p>
              <ul className="grid w-full grid-cols-2 gap-1 font-mono text-sm text-foreground sm:grid-cols-3">
                {backupCodes.map((code) => (
                  <li key={code}>{code}</li>
                ))}
              </ul>
              <Button type="button" size="sm" variant="outline" onClick={() => setBackupCodes(null)}>
                Я сохранил коды
              </Button>
            </AlertDescription>
          </Alert>
        )}

        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}

        {!user.totp_enabled && !setup && (
          <Button onClick={startSetup} disabled={busy}>
            {busy ? "Подготовка…" : "Включить 2FA"}
          </Button>
        )}

        {!user.totp_enabled && setup && (
          <div className="space-y-4">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
              <img src={setup.qr} alt="QR-код для подключения 2FA" className="size-48 rounded-md border" />
              <div className="space-y-2 text-sm">
                <p className="font-medium">Отсканируйте QR-код в приложении-аутентификаторе.</p>
                <p className="text-muted-foreground">Если камера недоступна, добавьте ключ вручную:</p>
                <code className="block rounded-md bg-secondary p-2 text-xs break-all">{setup.otpauth_url}</code>
              </div>
            </div>
            <TotpEnableForm
              onEnabled={(codes) => {
                setBackupCodes(codes);
                setSetup(null);
                onUserChange({ ...user, totp_enabled: true });
              }}
            />
            <Button type="button" variant="ghost" size="sm" onClick={() => setSetup(null)}>
              Отмена
            </Button>
          </div>
        )}

        {user.totp_enabled && <TotpDisableForm onDisabled={() => onUserChange({ ...user, totp_enabled: false })} />}

        <div className="space-y-4 border-t border-edge/70 pt-5">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            Пароль администратора
            <InfoHint title="Смена пароля">
              После смены пароля все остальные сессии администратора завершаются. Если включена 2FA, потребуется
              подтвердить вход кодом из приложения.
            </InfoHint>
          </div>
          <AdminPasswordForm onRequireTwoFactor={onRequireTwoFactor} />
        </div>
      </CardContent>
    </Card>
  );
}

type DashboardProps = {
  user: User;
  onUserChange: (user: User) => void;
  onLogout: () => void;
  onRequireTwoFactor: (token: string) => void;
};

type Section = "dashboard" | "inbounds" | "cascade" | "cdn" | "stub" | "users";

const NAV_ITEMS: { id: Section; label: string; hint: string; title: string; description: string }[] = [
  {
    id: "dashboard",
    label: "Дашборд",
    hint: "Обзор узла",
    title: "Дашборд",
    description: "Состояние сервера, ядер, проверок и безопасности в реальном времени.",
  },
  {
    id: "inbounds",
    label: "Инбаунды",
    hint: "Протоколы",
    title: "Инбаунды",
    description: "Протоколы Xray, sing-box, mita и mtg, маршрутизация и блокировки.",
  },
  {
    id: "cascade",
    label: "Каскад",
    hint: "RU → SSH → VPS",
    title: "Каскад",
    description: "Входной узел в RU и SSH-туннель до этого сервера.",
  },
  {
    id: "cdn",
    label: "CDN",
    hint: "XHTTP + TLS",
    title: "CDN",
    description: "VLESS + XHTTP + TLS за Cloudflare и управление TLS-сертификатами.",
  },
  {
    id: "stub",
    label: "Заглушка сайта",
    hint: "Корень домена",
    title: "Заглушка сайта",
    description: "HTML-страница, которая отдаётся по корню домена вместо панели.",
  },
  {
    id: "users",
    label: "Пользователи и Группы",
    hint: "Доступы и подписки",
    title: "Пользователи и Группы",
    description: "Пользователи, лимиты, ссылки, QR-коды подписок и группы.",
  },
];

function initialSection(): Section {
  const hash = window.location.hash.replace(/^#/, "");
  return NAV_ITEMS.some((item) => item.id === hash) ? (hash as Section) : "dashboard";
}

function NavIcon({ id }: { id: Section }) {
  const common = {
    width: 19,
    height: 19,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.9,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };
  switch (id) {
    case "dashboard":
      return (
        <svg {...common}>
          <rect x="3" y="3" width="7" height="9" rx="1.5" />
          <rect x="14" y="3" width="7" height="5" rx="1.5" />
          <rect x="14" y="12" width="7" height="9" rx="1.5" />
          <rect x="3" y="16" width="7" height="5" rx="1.5" />
        </svg>
      );
    case "inbounds":
      return (
        <svg {...common}>
          <rect x="2" y="3" width="20" height="8" rx="2" />
          <rect x="2" y="13" width="20" height="8" rx="2" />
          <line x1="6" y1="7" x2="6.01" y2="7" />
          <line x1="6" y1="17" x2="6.01" y2="17" />
        </svg>
      );
    case "cascade":
      return (
        <svg {...common}>
          <circle cx="5" cy="12" r="2" />
          <circle cx="19" cy="12" r="2" />
          <path d="M7 12h10" />
          <path d="M12 5v4" />
          <path d="M12 15v4" />
        </svg>
      );
    case "cdn":
      return (
        <svg {...common}>
          <path d="M17.5 19H7a5 5 0 0 1-.8-9.94A6 6 0 0 1 17.8 8.5 4.5 4.5 0 0 1 17.5 19Z" />
        </svg>
      );
    case "stub":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18" />
          <path d="M12 3a14 14 0 0 1 0 18" />
          <path d="M12 3a14 14 0 0 0 0 18" />
        </svg>
      );
    case "users":
      return (
        <svg {...common}>
          <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
          <circle cx="9" cy="7" r="4" />
          <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
          <path d="M16 3.13a4 4 0 0 1 0 7.75" />
        </svg>
      );
  }
}

export function Dashboard({ user, onUserChange, onLogout, onRequireTwoFactor }: DashboardProps) {
  const [tick, setTick] = useState(0);
  const [section, setSection] = useState<Section>(() => initialSection());
  const changed = () => setTick((t) => t + 1);
  const current = NAV_ITEMS.find((item) => item.id === section) ?? NAV_ITEMS[0];

  const selectSection = (next: Section) => {
    setSection(next);
    window.history.replaceState(null, "", `#${next}`);
    if (window.innerWidth < 1024) {
      window.requestAnimationFrame(() => {
        document
          .querySelector(`[data-mobile-nav="${next}"]`)
          ?.scrollIntoView({ block: "nearest", inline: "center", behavior: "smooth" });
        if (window.scrollY > 140) window.scrollTo({ top: 0, behavior: "smooth" });
      });
    }
  };

  return (
    <div className="min-h-dvh p-2.5 sm:p-4">
      <header className="sticky top-2 z-30 mx-auto mb-3 max-w-[1440px] sm:top-3 sm:mb-4">
        <div className="flex items-center gap-2.5 rounded-[26px] border border-edge bg-glass-2 px-3 py-2.5 shadow-[inset_0_1px_0_var(--hi),0_30px_60px_-28px_rgba(0,0,0,0.7)] backdrop-blur-xl sm:gap-3 sm:px-4">
          <div className="flex size-11 shrink-0 items-center justify-center rounded-full bg-primary font-display text-lg text-primary-foreground shadow-[0_8px_16px_-8px_rgba(0,0,0,0.5)]">
            N
          </div>
          <div className="font-display text-base tracking-tight sm:text-lg">NoriPanel</div>
          <div className="hidden items-center gap-2 rounded-full bg-glass-2 px-3.5 py-1.5 text-xs font-semibold text-foreground md:flex">
            <span className="size-2 rounded-full bg-primary shadow-[0_0_10px_var(--primary)]" />
            Онлайн
          </div>
          <div className="min-w-0 flex-1" />
          <Button variant="outline" size="icon" asChild>
            <a
              href="https://github.com/mrmxssclxck/noripanel"
              target="_blank"
              rel="noreferrer"
              aria-label="NoriPanel на GitHub"
              title="NoriPanel на GitHub"
              className="size-9 sm:size-10"
            >
              <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.11.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.53-1.34-1.29-1.7-1.29-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.23-1.28-5.23-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14v3.17c0 .31.21.68.8.56A11.5 11.5 0 0 0 12 .5Z" />
              </svg>
            </a>
          </Button>
          <div className="hidden items-center gap-2 rounded-full bg-glass-2 px-3.5 py-1.5 text-xs font-semibold text-foreground sm:flex">
            <span className="size-1.5 rounded-full bg-primary" />
            <span className="max-w-28 truncate">{user.username}</span>
          </div>
          <Button variant="outline" size="sm" onClick={onLogout} className="gap-1.5">
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
              <polyline points="16 17 21 12 16 7" />
              <line x1="21" y1="12" x2="9" y2="12" />
            </svg>
            Выйти
          </Button>
        </div>
      </header>

      <div className="safe-bottom mx-auto flex max-w-[1440px] gap-3 sm:gap-4">
        <aside className="hidden w-60 shrink-0 lg:block">
          <nav className="sticky top-[86px] rounded-[34px] border border-edge bg-glass-2 p-3 shadow-[inset_0_1px_0_var(--hi),0_30px_60px_-28px_rgba(0,0,0,0.7)] backdrop-blur-xl">
            <div className="px-3 pt-2 pb-3 text-[11px] font-bold tracking-[0.16em] text-muted-foreground uppercase">
              Навигация
            </div>
            <div className="space-y-1">
              {NAV_ITEMS.map((item) => {
                const active = section === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => selectSection(item.id)}
                    className={cn(
                      "group flex w-full items-center gap-3 rounded-full p-1.5 pr-4 text-left transition-all duration-200",
                      active
                        ? "bg-primary text-primary-foreground shadow-[0_12px_22px_-12px_rgba(0,0,0,0.55)]"
                        : "text-muted-foreground hover:bg-glass-2 hover:text-white",
                    )}
                  >
                    <span
                      className={cn(
                        "flex size-9 shrink-0 items-center justify-center rounded-full transition-colors",
                        active
                          ? "bg-primary-foreground/15 text-primary-foreground"
                          : "bg-glass-2 text-foreground/85 group-hover:bg-glass-3",
                      )}
                    >
                      <NavIcon id={item.id} />
                    </span>
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-semibold">{item.label}</span>
                      <span
                        className={cn(
                          "block truncate text-[11px] font-medium",
                          active ? "text-primary-foreground/60" : "text-muted-foreground/70",
                        )}
                      >
                        {item.hint}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          </nav>
        </aside>

        <main className="min-w-0 flex-1">
          <div className="no-scrollbar sticky top-[72px] z-20 mb-3 flex gap-1.5 overflow-x-auto rounded-full border border-edge bg-glass-2 p-1.5 shadow-[inset_0_1px_0_var(--hi)] backdrop-blur-xl sm:top-[80px] lg:hidden">
            {NAV_ITEMS.map((item) => {
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-mobile-nav={item.id}
                  onClick={() => selectSection(item.id)}
                  className={cn(
                    "min-h-9 shrink-0 scroll-mx-4 rounded-full px-4 py-2 text-sm font-semibold whitespace-nowrap transition-all duration-200",
                    active
                      ? "bg-primary text-primary-foreground shadow-[0_10px_24px_-14px_rgba(0,0,0,0.55)]"
                      : "text-muted-foreground hover:bg-glass-2 hover:text-white",
                  )}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          <section className="rounded-[30px] border border-edge bg-glass shadow-[inset_0_1px_0_var(--hi),0_30px_60px_-28px_rgba(0,0,0,0.7)]">
            <div className="px-5 pt-6 pb-5 sm:px-8 sm:pt-7">
              <h1 className="font-display text-[22px] leading-tight tracking-[-0.02em] sm:text-[28px]">
                {current.title}
              </h1>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-muted-foreground">{current.description}</p>
            </div>

            <div key={section} className="page-enter px-4 pb-5 sm:px-7 sm:pb-7">
              {section === "dashboard" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <StatusCard tick={tick} />
                  <CascadeStatusCard tick={tick} />
                  <CoreCard tick={tick} onChanged={changed} />
                  <SystemCard tick={tick} />
                  <ChecksCard tick={tick} />
                  <TelegramCard tick={tick} onChanged={changed} />
                  <SecurityCard
                    user={user}
                    onUserChange={onUserChange}
                    onRequireTwoFactor={onRequireTwoFactor}
                  />
                </div>
              )}

              {section === "inbounds" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <InboundsCard tick={tick} onChanged={changed} />
                </div>
              )}

              {section === "cascade" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <CascadeEntryCard tick={tick} onChanged={changed} />
                </div>
              )}

              {section === "cdn" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <CdnCard tick={tick} onChanged={changed} />
                  <CertsCard tick={tick} onChanged={changed} />
                </div>
              )}

              {section === "stub" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <StubCard tick={tick} onChanged={changed} />
                </div>
              )}

              {section === "users" && (
                <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2">
                  <UsersCard tick={tick} onChanged={changed} />
                </div>
              )}
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}
