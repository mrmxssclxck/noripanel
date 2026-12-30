import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type SSHView } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z.object({
  host: z.string().trim().min(1, "Укажите адрес Exit-узла"),
  port: z.number({ error: "Введите порт" }).int("Целый порт").min(1, "Порт 1–65535").max(65535, "Порт 1–65535"),
  user: z.string().trim().min(1, "Укажите пользователя SSH"),
  mode: z.enum(["fallback", "strict"]),
});

type Values = z.infer<typeof schema>;

const defaults: Values = { host: "", port: 22, user: "root", mode: "fallback" };

type Props = {
  tick: number;
  onChanged: () => void;
};

export function SSHCascadeCard({ tick, onChanged }: Props) {
  const [view, setView] = useState<SSHView | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });

  useEffect(() => {
    api
      .ssh()
      .then((v) => {
        setView(v);
        if (!form.formState.isDirty) {
          form.reset({ host: v.host, port: v.port || 22, user: v.user || "root", mode: v.mode === "strict" ? "strict" : "fallback" });
        }
      })
      .catch((err) => setError(errorMessage(err)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick]);

  const localAddr = view?.local_addr || "127.0.0.1:10808";

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const v = await api.saveSSH({ enabled: true, ...values, local_addr: localAddr });
      setView(v);
      form.reset(values);
      setNotice("SSH-каскад включён: трафик инбаундов направлен через Exit-узел.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  });

  const disable = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const v = await api.saveSSH({
        enabled: false,
        host: view?.host || "",
        port: view?.port || 22,
        user: view?.user || "root",
        mode: view?.mode === "strict" ? "strict" : "fallback",
        local_addr: localAddr,
      });
      setView(v);
      setNotice("SSH-каскад выключен: трафик идёт напрямую.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const st = view?.status;
  const hint = view ? (view.mode === "strict" ? "strict" : "fallback") : "fallback";

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle>SSH-каскад (Entry → Exit)</CardTitle>
        <CardDescription>
          Трафик инбаундов идёт через локальный SOCKS5-туннель к Exit-узлу по SSH (ключ ed25519, known_hosts).
          В режиме fallback при недоступности туннеля трафик идёт напрямую.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {notice && (
          <Alert>
            <AlertDescription className="text-foreground">{notice}</AlertDescription>
          </Alert>
        )}

        <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
          <div className="space-y-0.5">
            <dt className="text-muted-foreground">Каскад</dt>
            <dd className="font-medium">{view?.enabled ? "включён" : "выключен"}</dd>
          </div>
          <div className="space-y-0.5">
            <dt className="text-muted-foreground">Туннель</dt>
            <dd className="font-medium">
              {st?.connected ? "подключён" : st?.running ? "подключение…" : "остановлен"}
              {st && st.reconnects > 0 ? ` · переподключений: ${st.reconnects}` : ""}
            </dd>
          </div>
          <div className="space-y-0.5">
            <dt className="text-muted-foreground">Exit</dt>
            <dd className="font-medium break-all">{st?.exit || "—"}</dd>
          </div>
          <div className="space-y-0.5">
            <dt className="text-muted-foreground">Локальный SOCKS5</dt>
            <dd className="font-medium break-all">{st?.listen_addr || localAddr}</dd>
          </div>
          {st?.last_error && (
            <div className="col-span-2 space-y-0.5 sm:col-span-4">
              <dt className="text-muted-foreground">Последняя ошибка туннеля</dt>
              <dd className="font-mono text-xs break-all text-destructive">{st.last_error}</dd>
            </div>
          )}
        </dl>

        <div className="space-y-2">
          <div className="text-sm font-medium">Публичный ключ панели</div>
          <p className="text-sm text-muted-foreground">
            Добавьте его в <code>~/.ssh/authorized_keys</code> пользователя на Exit-узле (или выполните{" "}
            <code>nori ssh key</code> на Entry).
          </p>
          <code className="block rounded-md bg-secondary p-2 text-xs break-all">{view?.public_key || "…"}</code>
          {view?.fingerprint && <p className="text-xs text-muted-foreground">Отпечаток: {view.fingerprint}</p>}
        </div>

        <form onSubmit={onSubmit} className="space-y-4 rounded-lg border p-4" noValidate>
          <div className="text-sm font-medium">Параметры Exit-узла</div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-2">
              <Label htmlFor="ssh-host">Адрес Exit</Label>
              <Input id="ssh-host" placeholder="203.0.113.10" {...form.register("host")} />
              {form.formState.errors.host && (
                <p className="text-sm text-destructive">{form.formState.errors.host.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="ssh-port">Порт</Label>
              <Input id="ssh-port" type="number" min={1} max={65535} {...form.register("port", { valueAsNumber: true })} />
              {form.formState.errors.port && (
                <p className="text-sm text-destructive">{form.formState.errors.port.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="ssh-user">Пользователь</Label>
              <Input id="ssh-user" placeholder="root" {...form.register("user")} />
              {form.formState.errors.user && (
                <p className="text-sm text-destructive">{form.formState.errors.user.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label>Режим</Label>
              <Select
                value={form.watch("mode")}
                onValueChange={(v) => form.setValue("mode", v as Values["mode"], { shouldValidate: true })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fallback">fallback — прямое при обрыве</SelectItem>
                  <SelectItem value="strict">strict — только через Exit</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy}>
              {busy ? "Применение…" : "Сохранить и включить"}
            </Button>
            <Button type="button" variant="outline" onClick={disable} disabled={busy || !view?.enabled}>
              Отключить каскад
            </Button>
            {view?.enabled && <span className="self-center text-xs text-muted-foreground">текущий режим: {hint}</span>}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
