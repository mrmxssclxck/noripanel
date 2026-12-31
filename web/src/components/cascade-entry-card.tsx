import { useEffect, useState } from "react";
import { z } from "zod";

import { api, errorMessage, type CascadeInput, type CascadeSettings } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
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
  const [entrySSHUser, setEntrySSHUser] = useState("root");
  const [entrySSHPort, setEntrySSHPort] = useState(22);
  const [useSSH, setUseSSH] = useState(true);
  const [sshUser, setSshUser] = useState("root");
  const [sshPort, setSshPort] = useState(22);
  const [sshKey, setSshKey] = useState("/root/.ssh/id_ed25519_relay");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState("");

  const applySettings = (c: CascadeSettings) => {
    setCascade(c);
    setEntryHost(c.entry_host);
    setEntrySSHUser(c.entry_ssh_user || "root");
    setEntrySSHPort(c.entry_ssh_port || 22);
    setUseSSH(c.ssh);
    setSshUser(c.ssh_user || "root");
    setSshPort(c.ssh_port || 22);
    setSshKey(c.ssh_key || "/root/.ssh/id_ed25519_relay");
  };

  useEffect(() => {
    api
      .cascadeSettings()
      .then(applySettings)
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const buildPayload = (): CascadeInput | null => {
    setError("");
    setNotice("");
    const parsed = z
      .string()
      .trim()
      .regex(/^[^\s/\\]+$|^$/u, "Укажите домен или IP без схемы и пути")
      .safeParse(entryHost);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Некорректный адрес входного узла");
      return null;
    }
    const portValid = Number.isInteger(sshPort) && sshPort >= 1 && sshPort <= 65535;
    const entryPortValid = Number.isInteger(entrySSHPort) && entrySSHPort >= 1 && entrySSHPort <= 65535;
    if (!entryPortValid) {
      setError("Порт SSH на RU-сервере должен быть от 1 до 65535");
      return null;
    }
    if (useSSH && !portValid) {
      setError("Порт SSH этого сервера должен быть от 1 до 65535");
      return null;
    }
    if (useSSH && !sshKey.trim()) {
      setError("Укажите путь к SSH-ключу");
      return null;
    }
    if (entrySSHUser.trim() && /[\s@/\\]/.test(entrySSHUser.trim())) {
      setError("Некорректное имя пользователя SSH на RU-сервере");
      return null;
    }
    return {
      entry_host: parsed.data,
      entry_ssh_user: entrySSHUser.trim() || "root",
      entry_ssh_port: entrySSHPort || 22,
      ssh: useSSH,
      ssh_user: sshUser.trim() || "root",
      ssh_port: sshPort || 22,
      ssh_key: sshKey.trim() || "/root/.ssh/id_ed25519_relay",
    };
  };

  const save = async () => {
    const payload = buildPayload();
    if (!payload) return;
    setBusy(true);
    try {
      const res = await api.saveCascadeSettings(payload);
      applySettings(res);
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

  const provision = async () => {
    const payload = buildPayload();
    if (!payload) return;
    if (!payload.entry_host) {
      setError("Укажите IP или домен входного узла (RU)");
      return;
    }
    if (!useSSH) {
      setError("Для настройки по паролю включите SSH-туннель");
      return;
    }
    if (!password.trim()) {
      setError("Введите пароль root на RU-сервере");
      return;
    }
    if (
      !window.confirm(
        `Подключиться к ${payload.entry_host}:${payload.entry_ssh_port} по паролю (${payload.entry_ssh_user}) и настроить ретранслятор? ` +
          `На RU-сервере будет установлен nori и перезапущена служба nori-relay. Пароль не сохраняется.`,
      )
    ) {
      return;
    }
    setProvisioning(true);
    try {
      const res = await api.provisionCascade({ ...payload, password: password.trim() });
      applySettings(res);
      setPassword("");
      setNotice(
        "RU-сервер настроен: SSH-ключ сгенерирован и добавлен в authorized_keys этого сервера, nori установлен, служба nori-relay запущена. Пароль не сохранён.",
      );
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setProvisioning(false);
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

  const disabled = busy || provisioning;

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Каскад: входной узел (RU) → этот сервер по SSH
          <InfoHint title="Схема каскада">
            Схема: Пользователь → RU-VPS → (SSH-туннель) → этот VPS с NoriPanel → интернет. На RU-сервере панель не
            нужна: он сам подключается по SSH к этому серверу, TCP-порты идут через SSH direct-tcpip, UDP — через
            локальный UDP-over-SSH агент панели.
          </InfoHint>
        </CardTitle>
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
            <Label htmlFor="cascade-entry-user">SSH-пользователь на RU-сервере</Label>
            <Input
              id="cascade-entry-user"
              value={entrySSHUser}
              placeholder="root"
              onChange={(e) => setEntrySSHUser(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="cascade-entry-port">SSH-порт на RU-сервере</Label>
            <Input
              id="cascade-entry-port"
              type="number"
              min={1}
              max={65535}
              value={entrySSHPort}
              onChange={(e) => setEntrySSHPort(Number(e.target.value))}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="cascade-ssh-user">SSH-пользователь на этом сервере (для relay)</Label>
            <Input id="cascade-ssh-user" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="cascade-ssh-port">SSH-порт этого сервера (для relay)</Label>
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
        <Button type="button" onClick={save} disabled={disabled}>
          {busy ? "Сохранение…" : "Сохранить входной узел"}
        </Button>

        <div className="space-y-3 rounded-lg border border-primary/25 bg-primary/[0.03] p-3 sm:p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            Быстрая настройка RU-сервера по паролю
            <InfoHint title="Быстрая настройка">
              Панель один раз подключится к RU-серверу по SSH как <code>{entrySSHUser.trim() || "root"}</code> (порт{" "}
              {entrySSHPort || 22}) с паролем, сгенерирует ed25519-ключ, добавит его в <code>authorized_keys</code> этого
              сервера, установит <code>nori</code> и запустит <code>nori-relay.service</code>. Пароль используется только
              для подключения и не сохраняется в БД и логах.
            </InfoHint>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-72">
              <Label htmlFor="cascade-entry-password">Пароль SSH на RU-сервере</Label>
              <Input
                id="cascade-entry-password"
                type="password"
                autoComplete="new-password"
                placeholder="Введите пароль"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <Button type="button" onClick={provision} disabled={disabled || !entryHost.trim() || !password.trim()}>
              {provisioning ? "Настройка RU-сервера…" : "Подключиться по паролю и настроить"}
            </Button>
          </div>
        </div>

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
                  Ручная настройка: на RU-сервере создайте ключ и добавьте его на этот VPS (ssh-copy-id запросит пароль
                  этого сервера):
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
                  Ручной запуск ретранслятора на RU-сервере (под root, бинарник `nori` в `/usr/local/bin/`):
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
                  Автозапуск на RU вручную: <code>bash install-relay.sh --binary /root/nori-linux-amd64 --ssh{" "}
                  {cascade.ssh_user}@{cascade.target_host || "<VPS>"}
                  {cascade.ssh_port && cascade.ssh_port !== 22 ? `:${cascade.ssh_port}` : ""} --ssh-key{" "}
                  {cascade.ssh_key} --ports {cascade.ports.join(",")}</code>. Откройте эти порты TCP+UDP в файрволе
                  RU-сервера.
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
