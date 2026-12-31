import { useEffect, useState } from "react";

import { api, errorMessage, type Core, type UpdateInfo } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CoreCard({ tick, onChanged }: Props) {
  const [xray, setXray] = useState<Core | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState<"" | "install" | "apply" | "check" | "update">("");
  const [update, setUpdate] = useState<UpdateInfo | null>(null);

  const checkUpdate = async () => {
    setError("");
    setNotice("");
    setBusy("check");
    try {
      setUpdate(await api.updateCheck());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const applyUpdate = async () => {
    setError("");
    setNotice("");
    setBusy("update");
    try {
      const res = await api.updateApply();
      setUpdate(res);
      setNotice(
        res.updated
          ? res.restarting
            ? "Панель обновлена, служба перезапускается — страница перезагрузится через несколько секунд."
            : "Панель обновлена. Перезапустите службу вручную: systemctl restart nori."
          : "Установлена последняя версия.",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  useEffect(() => {
    api
      .cores()
      .then(({ cores }) => {
        setXray(cores.find((c) => c.name === "xray") ?? null);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const install = async () => {
    setError("");
    setBusy("install");
    try {
      await api.installCore("xray");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const apply = async () => {
    setError("");
    setBusy("apply");
    try {
      await api.applyXray();
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Ядро Xray</CardTitle>
        <CardDescription>Загрузка с проверкой SHA-256, валидация конфига и запуск процесса.</CardDescription>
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
        {xray && (
          <dl className="grid grid-cols-2 gap-3 text-sm">
            <div className="space-y-0.5">
              <dt className="text-muted-foreground">Версия</dt>
              <dd className="font-medium">{xray.installed ? xray.version || "установлено" : "не установлено"}</dd>
            </div>
            <div className="space-y-0.5">
              <dt className="text-muted-foreground">Процесс</dt>
              <dd className="font-medium">
                {xray.running ? `запущен (pid ${xray.pid})` : "остановлен"}
                {xray.restarts > 0 ? ` · перезапусков: ${xray.restarts}` : ""}
              </dd>
            </div>
            {xray.last_error && (
              <div className="col-span-2 space-y-0.5">
                <dt className="text-muted-foreground">Последняя ошибка</dt>
                <dd className="font-mono text-xs break-all text-destructive">{xray.last_error}</dd>
              </div>
            )}
          </dl>
        )}
        <div className="flex flex-wrap gap-2">
          <Button onClick={install} disabled={busy !== ""}>
            {busy === "install" ? "Загрузка…" : xray?.installed ? "Обновить Xray" : "Установить Xray"}
          </Button>
          <Button variant="outline" onClick={apply} disabled={busy !== "" || !xray?.installed}>
            {busy === "apply" ? "Применение…" : "Применить конфиг"}
          </Button>
        </div>
        <div className="space-y-2 border-t pt-4">
          <div className="text-sm font-medium">Обновление панели</div>
          {update && (
            <p className="text-sm text-muted-foreground">
              {update.no_release ? (
                <>
                  Установлена {update.current}; на GitHub пока нет опубликованных релизов
                  {update.latest ? ` (последний тег: ${update.latest})` : ""}. Автообновление станет доступно после
                  публикации релиза с файлами nori-linux-amd64 и nori-linux-arm64.
                </>
              ) : (
                <>
                  Установлена {update.current}; последняя — {update.latest}
                  {update.available ? "" : " (обновление не требуется)"}
                </>
              )}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={checkUpdate} disabled={busy !== ""}>
              {busy === "check" ? "Проверка…" : "Проверить обновления"}
            </Button>
            {update?.available && (
              <Button size="sm" onClick={applyUpdate} disabled={busy !== ""}>
                {busy === "update" ? "Обновление…" : `Обновить до ${update.latest}`}
              </Button>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
