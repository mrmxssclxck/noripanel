import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type ServerStatus, type User } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { CoreCard } from "@/components/core-card";
import { InboundsCard } from "@/components/inbounds-card";
import { UsersCard } from "@/components/users-card";
import { CertsCard } from "@/components/certs-card";
import { CascadeEntryCard } from "@/components/cascade-entry-card";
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
    <Card>
      <CardHeader>
        <CardTitle>Состояние сервера</CardTitle>
        <CardDescription>Основные сведения о панели и узле.</CardDescription>
      </CardHeader>
      <CardContent>
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {!status && !error && <p className="text-sm text-muted-foreground">Загрузка…</p>}
        {status && (
          <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
            {rows.map(([label, value]) => (
              <div key={label} className="space-y-0.5">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="font-medium break-all">{value}</dd>
              </div>
            ))}
          </dl>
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
};

function SecurityCard({ user, onUserChange }: SecurityProps) {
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
        <CardTitle>Двухфакторная аутентификация</CardTitle>
        <CardDescription>
          {user.totp_enabled
            ? "2FA включена: при входе потребуется код из приложения."
            : "2FA выключена. Защитите вход в панель кодом из приложения-аутентификатора."}
        </CardDescription>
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
      </CardContent>
    </Card>
  );
}

type DashboardProps = {
  user: User;
  onUserChange: (user: User) => void;
  onLogout: () => void;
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

export function Dashboard({ user, onUserChange, onLogout }: DashboardProps) {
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
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b border-white/[0.06] bg-background/75 backdrop-blur-2xl">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6 md:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-primary via-primary to-[oklch(0.7_0.16_220)] text-sm font-bold text-primary-foreground shadow-[0_10px_30px_-12px_var(--primary)]">
              N
            </div>
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight">NoriPanel</div>
              <div className="truncate text-[10px] uppercase tracking-[0.14em] text-muted-foreground sm:text-[11px] sm:tracking-[0.16em]">
                Proxy control
              </div>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <div className="hidden items-center gap-2 rounded-full border border-white/[0.08] bg-white/[0.03] px-3 py-1.5 text-xs text-muted-foreground sm:flex">
              <span className="size-1.5 rounded-full bg-primary shadow-[0_0_10px_var(--primary)]" />
              {user.username}
            </div>
            <Button variant="outline" size="sm" onClick={onLogout}>
              Выйти
            </Button>
          </div>
        </div>
      </header>

      <div className="safe-bottom mx-auto flex max-w-7xl gap-6 px-4 py-4 sm:px-6 sm:py-5 md:px-8 md:py-6">
        <aside className="hidden w-60 shrink-0 lg:block">
          <nav className="sticky top-20 space-y-1 rounded-2xl border border-white/[0.07] bg-card/55 p-2 backdrop-blur-xl">
            <div className="px-2.5 pt-1.5 pb-2 text-[11px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
              Навигация
            </div>
            {NAV_ITEMS.map((item) => {
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectSection(item.id)}
                  className={cn(
                    "group flex w-full flex-col items-start gap-0.5 rounded-xl px-3 py-2.5 text-left transition-all duration-200",
                    active
                      ? "bg-primary text-primary-foreground shadow-[0_12px_30px_-14px_var(--primary)]"
                      : "text-muted-foreground hover:bg-white/[0.05] hover:text-foreground",
                  )}
                >
                  <span className="text-sm font-medium">{item.label}</span>
                  <span
                    className={cn(
                      "text-[11px]",
                      active ? "text-primary-foreground/70" : "text-muted-foreground/70",
                    )}
                  >
                    {item.hint}
                  </span>
                </button>
              );
            })}
          </nav>
        </aside>

        <main className="min-w-0 flex-1 space-y-4 sm:space-y-6">
          <div className="no-scrollbar sticky top-[61px] z-20 -mx-4 flex gap-2 overflow-x-auto border-b border-white/[0.06] bg-background/85 px-4 py-2 backdrop-blur-xl sm:-mx-6 sm:px-6 lg:hidden">
            {NAV_ITEMS.map((item) => {
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-mobile-nav={item.id}
                  onClick={() => selectSection(item.id)}
                  className={cn(
                    "min-h-10 shrink-0 scroll-mx-4 whitespace-nowrap rounded-xl border px-3.5 py-2 text-sm font-medium transition-all duration-200",
                    active
                      ? "border-primary bg-primary text-primary-foreground shadow-[0_10px_24px_-14px_var(--primary)]"
                      : "border-white/10 bg-card/60 text-muted-foreground backdrop-blur hover:text-foreground",
                  )}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          <div className="space-y-1 sm:space-y-1.5">
            <div className="text-[10px] font-medium uppercase tracking-[0.2em] text-primary/80 sm:text-[11px]">
              NoriPanel workspace
            </div>
            <h1 className="text-xl font-semibold tracking-tight sm:text-2xl md:text-3xl">{current.title}</h1>
            <p className="max-w-2xl text-sm text-muted-foreground">{current.description}</p>
          </div>

          <div key={section} className="page-enter">
            {section === "dashboard" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <StatusCard tick={tick} />
                <CoreCard tick={tick} onChanged={changed} />
                <SystemCard tick={tick} />
                <ChecksCard tick={tick} />
                <TelegramCard tick={tick} onChanged={changed} />
                <SecurityCard user={user} onUserChange={onUserChange} />
              </div>
            )}

            {section === "inbounds" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <InboundsCard tick={tick} onChanged={changed} />
              </div>
            )}

            {section === "cascade" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <CascadeEntryCard tick={tick} onChanged={changed} />
              </div>
            )}

            {section === "cdn" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <CdnCard tick={tick} onChanged={changed} />
                <CertsCard tick={tick} onChanged={changed} />
              </div>
            )}

            {section === "stub" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <StubCard tick={tick} onChanged={changed} />
              </div>
            )}

            {section === "users" && (
              <div className="grid grid-cols-1 gap-4 sm:gap-5 lg:grid-cols-2 lg:gap-6">
                <UsersCard tick={tick} onChanged={changed} />
              </div>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
