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
  const [useSSH, setUseSSH] = useState(true);
  const [sshUser, setSshUser] = useState("root");
  const [sshPort, setSshPort] = useState(22);
  const [sshKey, setSshKey] = useState("/root/.ssh/id_ed25519_relay");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState("");

  useEffect(() => {
    api
      .cascadeSettings()
      .then((c) => {
        setCascade(c);
        setEntryHost(c.entry_host);
        setUseSSH(c.ssh);
        setSshUser(c.ssh_user || "root");
        setSshPort(c.ssh_port || 22);
        setSshKey(c.ssh_key || "/root/.ssh/id_ed25519_relay");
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
    const portValid = Number.isInteger(sshPort) && sshPort >= 1 && sshPort <= 65535;
    if (useSSH && !portValid) {
      setError("Порт SSH должен быть от 1 до 65535");
      return;
    }
    if (useSSH && !sshKey.trim()) {
      setError("Укажите путь к SSH-ключу");
      return;
    }
    setBusy(true);
    try {
      const res = await api.saveCascadeSettings({
        entry_host: parsed.data,
        ssh: useSSH,
        ssh_user: sshUser.trim() || "root",
        ssh_port: sshPort || 22,
        ssh_key: sshKey.trim() || "/root/.ssh/id_ed25519_relay",
      });
      setCascade(res);
      setEntryHost(res.entry_host);
      setUseSSH(res.ssh);
      setSshUser(res.ssh_user);
      setSshPort(res.ssh_port);
      setSshKey(res.ssh_key);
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

  const copy = async (text: string, key: string) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(key);
      setTimeout(() => setCopied(""), 1500);
    } catch {
      // Clipboard may be unavailable on non-HTTPS origins.
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle>Каскад: входной узел (RU) → этот сервер по SSH</CardTitle>
        <CardDescription>
          Схема: Пользователь → RU-VPS → (SSH-туннель) → этот VPS с NoriPanel → интернет. На RU-сервере панель не нужна:
          он сам подключается по SSH к этому серверу, TCP-порты идут через SSH direct-tcpip, UDP — через локальный
          UDP-over-SSH агент панели.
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
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <div className="space-y-2 sm:col-span-2">
            <Label htmlFor="cascade-host">IP или домен входного узла (RU, пусто — выключено)</Label>
            <Input
              id="cascade-host"
              placeholder="203.0.113.10"
              value={entryHost}
              onChange={(e) => setEntryHost(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="cascade-ssh-user">SSH-пользователь</Label>
            <Input id="cascade-ssh-user" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="cascade-ssh-port">SSH-порт</Label>
            <Input
              id="cascade-ssh-port"
              type="number"
              min={1}
              max={65535}
              value={sshPort}
              onChange={(e) => setSshPort(Number(e.target.value))}
            />
          </div>
          <div className="space-y-2 sm:col-span-2">
            <Label htmlFor="cascade-ssh-key">SSH-ключ на RU-сервере</Label>
            <Input
              id="cascade-ssh-key"
              value={sshKey}
              onChange={(e) => setSshKey(e.target.value)}
              placeholder="/root/.ssh/id_ed25519_relay"
            />
          </div>
          <div className="flex items-end sm:col-span-2">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={useSSH} onChange={(e) => setUseSSH(e.target.checked)} />
              Использовать SSH-туннель (рекомендуется)
            </label>
          </div>
        </div>
        <Button type="button" onClick={save} disabled={busy}>
          {busy ? "Сохранение…" : "Сохранить входной узел"}
        </Button>

        {cascade && cascade.ports.length > 0 && (
          <div className="space-y-3 rounded-lg border p-3">
            <div className="text-sm text-muted-foreground">
              Порты инбаундов: {cascade.ports.join(", ")}. Цель:{" "}
              <code>{cascade.target_host || "укажите «Адрес сервера для подписок» на вкладке «Пользователи и Группы»"}</code>
              {cascade.ssh && (
                <>
                  {" "}
                  · UDP-over-SSH агент панели: <code>{cascade.agent_addr}</code> (запущен на loopback автоматически)
                </>
              )}
            </div>
            {cascade.setup_cmd && (
              <div className="space-y-1">
                <div className="text-xs text-muted-foreground">
                  На RU-сервере один раз создайте ключ и добавьте его на этот VPS:
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <code className="min-w-0 flex-1 rounded-md bg-secondary p-2 text-xs break-all">
                    {cascade.setup_cmd}
                  </code>
                  <Button size="sm" variant="outline" onClick={() => copy(cascade.setup_cmd ?? "", "setup")}>
                    {copied === "setup" ? "Скопировано" : "Копировать"}
                  </Button>
                </div>
              </div>
            )}
            {cascade.relay_cmd ? (
              <div className="space-y-1">
                <div className="text-xs text-muted-foreground">
                  Запуск ретранслятора на RU-сервере (под root, бинарник `nori` в `/usr/local/bin/`):
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <code className="min-w-0 flex-1 rounded-md bg-secondary p-2 text-xs break-all">
                    {cascade.relay_cmd}
                  </code>
                  <Button size="sm" variant="outline" onClick={() => copy(cascade.relay_cmd ?? "", "cmd")}>
                    {copied === "cmd" ? "Скопировано" : "Копировать"}
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground">
                  Автозапуск на RU: `bash install-relay.sh --binary /root/nori-linux-amd64 --target{" "}
                  {cascade.target_host || "&lt;VPS&gt;"} --ports {cascade.ports.join(",")}` (скрипт сам составит
                  SSH-команду по настройкам выше). Откройте эти порты TCP+UDP в файрволе RU-сервера.
                </p>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                Сначала укажите «Адрес сервера для подписок» (домен/IP этого VPS), чтобы панель сформировала команду.
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
