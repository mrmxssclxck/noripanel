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
import { SSHCascadeCard } from "@/components/ssh-card";
import { CascadeEntryCard } from "@/components/cascade-entry-card";
import { CdnCard } from "@/components/cdn-card";
import { TelegramCard } from "@/components/telegram-card";
import { SystemCard } from "@/components/system-card";
import { ChecksCard } from "@/components/checks-card";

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

type Section = "dashboard" | "inbounds" | "cascade" | "cdn" | "users";

const NAV_ITEMS: { id: Section; label: string }[] = [
  { id: "dashboard", label: "Дашборд" },
  { id: "inbounds", label: "Инбаунды" },
  { id: "cascade", label: "Каскад" },
  { id: "cdn", label: "CDN" },
  { id: "users", label: "Пользователи и Группы" },
];

function initialSection(): Section {
  const hash = window.location.hash.replace(/^#/, "");
  return NAV_ITEMS.some((item) => item.id === hash) ? (hash as Section) : "dashboard";
}

export function Dashboard({ user, onUserChange, onLogout }: DashboardProps) {
  const [tick, setTick] = useState(0);
  const [section, setSection] = useState<Section>(() => initialSection());
  const changed = () => setTick((t) => t + 1);

  const selectSection = (next: Section) => {
    setSection(next);
    window.history.replaceState(null, "", `#${next}`);
  };

  return (
    <div className="min-h-screen bg-secondary/40">
      <header className="border-b bg-background">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3 md:px-8">
          <div>
            <div className="text-sm font-semibold">NoriPanel</div>
            <div className="text-xs text-muted-foreground">Администратор: {user.username}</div>
          </div>
          <Button variant="outline" size="sm" onClick={onLogout}>
            Выйти
          </Button>
        </div>
      </header>
      <div className="mx-auto flex max-w-6xl gap-6 px-4 py-6 md:px-8">
        <aside className="hidden w-52 shrink-0 md:block">
          <nav className="sticky top-6 space-y-1 rounded-xl border bg-background p-2">
            <div className="px-2 py-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground">
              Навигация
            </div>
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => selectSection(item.id)}
                className={cn(
                  "w-full rounded-md px-3 py-2 text-left text-sm font-medium transition-colors",
                  section === item.id
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-secondary hover:text-foreground",
                )}
              >
                {item.label}
              </button>
            ))}
          </nav>
        </aside>

        <main className="min-w-0 flex-1 space-y-6">
          <div className="flex gap-2 overflow-x-auto pb-1 md:hidden">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => selectSection(item.id)}
                className={cn(
                  "whitespace-nowrap rounded-md border px-3 py-1.5 text-sm font-medium transition-colors",
                  section === item.id
                    ? "border-primary bg-primary text-primary-foreground"
                    : "border-border bg-background text-muted-foreground",
                )}
              >
                {item.label}
              </button>
            ))}
          </div>

          {section === "dashboard" && (
            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <StatusCard tick={tick} />
              <CoreCard tick={tick} onChanged={changed} />
              <SystemCard tick={tick} />
              <ChecksCard tick={tick} />
              <TelegramCard tick={tick} onChanged={changed} />
              <SecurityCard user={user} onUserChange={onUserChange} />
            </div>
          )}

          {section === "inbounds" && (
            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <InboundsCard tick={tick} onChanged={changed} />
            </div>
          )}

          {section === "cascade" && (
            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <CascadeEntryCard tick={tick} onChanged={changed} />
              <SSHCascadeCard tick={tick} onChanged={changed} />
            </div>
          )}

          {section === "cdn" && (
            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <CdnCard tick={tick} onChanged={changed} />
              <CertsCard tick={tick} onChanged={changed} />
            </div>
          )}

          {section === "users" && (
            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <UsersCard tick={tick} onChanged={changed} />
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
