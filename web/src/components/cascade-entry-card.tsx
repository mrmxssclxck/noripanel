import { useEffect, useState } from "react";
import { z } from "zod";

import { api, errorMessage, type CascadeSettings } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CascadeEntryCard({ tick, onChanged }: Props) {
  const [cascade, setCascade] = useState<CascadeSettings | null>(null);
  const [entryHost, setEntryHost] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    api
      .cascadeSettings()
      .then((c) => {
        setCascade(c);
        setEntryHost(c.entry_host);
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const save = async () => {
    setError("");
    setNotice("");
    const parsed = z
      .string()
      .trim()
      .regex(/^[^\s/\\]+$|^$/u, "Укажите домен или IP без схемы и пути")
      .safeParse(entryHost);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Некорректный адрес входного узла");
      return;
    }
    setBusy(true);
    try {
      const res = await api.saveCascadeSettings(parsed.data);
      setCascade(res);
      setEntryHost(res.entry_host);
      setNotice(
        res.entry_host
          ? "Входной узел сохранён: ссылки подписки теперь указывают на него, трафик пойдёт через него на этот сервер."
          : "Входной узел отключён: ссылки снова указывают на этот сервер.",
      );
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    if (!cascade?.relay_cmd) return;
    try {
      await navigator.clipboard.writeText(cascade.relay_cmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable on non-HTTPS origins.
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle>Каскад: входной узел (RU) → этот сервер</CardTitle>
        <CardDescription>
          Пользователь → RU-VPS без панели → этот VPS с NoriPanel → интернет. На RU-узле достаточно прозрачного
          TCP+UDP ретранслятора: TLS/REALITY не терминируется, все пользователи и лимиты остаются здесь.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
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
        <div className="flex flex-wrap items-end gap-2">
          <div className="w-full space-y-2 sm:w-80">
            <Label htmlFor="cascade-host">IP или домен входного узла (пусто — выключено)</Label>
            <Input
              id="cascade-host"
              placeholder="203.0.113.10"
              value={entryHost}
              onChange={(e) => setEntryHost(e.target.value)}
            />
          </div>
          <Button type="button" onClick={save} disabled={busy}>
            {busy ? "Сохранение…" : "Сохранить входной узел"}
          </Button>
        </div>
        {cascade && cascade.ports.length > 0 && (
          <div className="space-y-2 rounded-lg border p-3">
            <div className="text-sm text-muted-foreground">
              Порты инбаундов: {cascade.ports.join(", ")}. Цель ретранслятора:{" "}
              <code>{cascade.target_host || "укажите «Адрес сервера для подписок» на вкладке «Пользователи»"}</code>
            </div>
            {cascade.relay_cmd ? (
              <div className="space-y-2">
                <div className="text-xs text-muted-foreground">
                  Команда на входном RU-VPS (под root, бинарник `nori` в `/usr/local/bin/`):
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <code className="min-w-0 flex-1 rounded-md bg-secondary p-2 text-xs break-all">
                    {cascade.relay_cmd}
                  </code>
                  <Button size="sm" variant="outline" onClick={copy}>
                    {copied ? "Скопировано" : "Копировать"}
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground">
                  Автозапуск: `bash install-relay.sh --binary /root/nori-linux-amd64 --target{" "}
                  {cascade.target_host || "&lt;VPS&gt;"} --ports {cascade.ports.join(",")}` — скрипт создаст службу
                  `nori-relay.service`. Откройте эти порты TCP+UDP в файрволе RU-VPS.
                </p>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                Сначала укажите «Адрес сервера для подписок» (домен/IP этого VPS), чтобы панель сформировала команду
                ретранслятора.
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
