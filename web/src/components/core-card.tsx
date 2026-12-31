import { useEffect, useState } from "react";

import { api, errorMessage, type Core, type CoreVersion, type UpdateInfo } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CoreCard({ tick, onChanged }: Props) {
  const [xray, setXray] = useState<Core | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState<"" | "install" | "apply" | "check" | "update" | "version" | "rollback">("");
  const [update, setUpdate] = useState<UpdateInfo | null>(null);
  const [versions, setVersions] = useState<CoreVersion[]>([]);
  const [selectedVersion, setSelectedVersion] = useState("");
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versionsError, setVersionsError] = useState("");

  const loadVersions = async () => {
    setVersionsLoading(true);
    setVersionsError("");
    try {
      const res = await api.coreVersions("xray");
      setVersions(res.versions ?? []);
    } catch (err) {
      setVersionsError(errorMessage(err));
    } finally {
      setVersionsLoading(false);
    }
  };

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

  useEffect(() => {
    void loadVersions();
  }, []);

  useEffect(() => {
    if (versions.length === 0) return;
    setSelectedVersion((prev) => {
      if (prev && versions.some((v) => v.version === prev)) return prev;
      return versions.find((v) => v.version === xray?.version)?.version ?? versions[0].version;
    });
  }, [versions, xray?.version]);

  const installLatest = async () => {
    setError("");
    setNotice("");
    setBusy("install");
    try {
      const res = await api.installCore("xray");
      setNotice(`Xray обновлён до ${res.installed.version}. Предыдущая версия сохранена для отката.`);
      onChanged();
      void loadVersions();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const installSelected = async () => {
    if (!selectedVersion) return;
    if (xray?.version === selectedVersion) {
      setNotice("Эта версия Xray уже установлена.");
      return;
    }
    if (
      !window.confirm(
        `Установить Xray ${selectedVersion}? Текущая версия ${xray?.version ?? "неизвестна"} будет сохранена для отката, Xray перезапустится.`,
      )
    ) {
      return;
    }
    setError("");
    setNotice("");
    setBusy("version");
    try {
      const res = await api.installCore("xray", selectedVersion);
      setNotice(`Xray установлен: ${res.installed.version}. Предыдущая версия сохранена для отката.`);
      onChanged();
      void loadVersions();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const rollback = async () => {
    if (!xray?.backup_version) return;
    if (
      !window.confirm(
        `Откатить Xray к ${xray.backup_version}? Текущая версия ${xray.version || "неизвестна"} станет резервной, Xray перезапустится.`,
      )
    ) {
      return;
    }
    setError("");
    setNotice("");
    setBusy("rollback");
    try {
      const res = await api.rollbackCore("xray");
      setNotice(`Выполнен откат Xray к ${res.installed.version}.`);
      onChanged();
      void loadVersions();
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
        <CardTitle className="flex flex-wrap items-center gap-2">
          Ядро Xray
          <InfoHint title="Ядро Xray">
            Загрузка с проверкой SHA-256, валидация конфига и запуск процесса.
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
        {xray && (
          <dl className="grid grid-cols-2 gap-3 text-sm">
            <div className="space-y-0.5">
              <dt className="text-muted-foreground">Версия</dt>
              <dd className="font-medium break-all">
                {xray.installed ? xray.version || "установлено" : "не установлено"}
              </dd>
            </div>
            <div className="space-y-0.5">
              <dt className="text-muted-foreground">Процесс</dt>
              <dd className="font-medium">
                {xray.running ? `запущен (pid ${xray.pid})` : "остановлен"}
                {xray.restarts > 0 ? ` · перезапусков: ${xray.restarts}` : ""}
              </dd>
            </div>
            {xray.backup_version && (
              <div className="col-span-2 space-y-0.5">
                <dt className="text-muted-foreground">Предыдущая версия (для отката)</dt>
                <dd className="font-medium break-all">{xray.backup_version}</dd>
              </div>
            )}
            {xray.last_error && (
              <div className="col-span-2 space-y-0.5">
                <dt className="text-muted-foreground">Последняя ошибка</dt>
                <dd className="font-mono text-xs break-all text-destructive">{xray.last_error}</dd>
              </div>
            )}
          </dl>
        )}
        <div className="flex flex-wrap gap-2">
          <Button onClick={installLatest} disabled={busy !== ""}>
            {busy === "install" ? "Загрузка…" : xray?.installed ? "Обновить до последней" : "Установить Xray"}
          </Button>
          <Button variant="outline" onClick={apply} disabled={busy !== "" || !xray?.installed}>
            {busy === "apply" ? "Применение…" : "Применить конфиг"}
          </Button>
        </div>

        <div className="space-y-3 border-t pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
              Версии Xray с GitHub
              <InfoHint title="Версии Xray">
                Список версий берётся из GitHub Releases XTLS/Xray-core. Перед сменой версии текущий бинарник
                сохраняется как резервная копия: после установки конфиг проверяется, Xray перезапускается, при ошибке
                запуска выполняется автоматический откат.
              </InfoHint>
            </div>
            <Button variant="ghost" size="sm" onClick={() => void loadVersions()} disabled={versionsLoading || busy !== ""}>
              {versionsLoading ? "Загрузка…" : "Обновить список"}
            </Button>
          </div>
          {versionsError && <p className="text-xs text-destructive">{versionsError}</p>}
          {versions.length === 0 && !versionsLoading && !versionsError && (
            <p className="text-xs text-muted-foreground">Опубликованные версии не найдены.</p>
          )}
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-64">
              <Label htmlFor="xray-version">Выберите версию</Label>
              <Select
                value={selectedVersion}
                onValueChange={setSelectedVersion}
                disabled={versionsLoading || versions.length === 0 || busy !== ""}
              >
                <SelectTrigger id="xray-version">
                  <SelectValue placeholder={versionsLoading ? "Загрузка…" : "Нет версий"} />
                </SelectTrigger>
                <SelectContent>
                  {versions.map((v) => (
                    <SelectItem key={v.version} value={v.version}>
                      {v.version}
                      {v.version === xray?.version ? " (установлена)" : ""}
                      {v.prerelease ? " (pre-release)" : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button
              size="sm"
              onClick={installSelected}
              disabled={busy !== "" || !selectedVersion || selectedVersion === xray?.version}
            >
              {busy === "version" ? "Установка…" : "Установить выбранную"}
            </Button>
            {xray?.backup_version && (
              <Button size="sm" variant="outline" onClick={rollback} disabled={busy !== ""}>
                {busy === "rollback" ? "Откат…" : `Откатить к ${xray.backup_version}`}
              </Button>
            )}
          </div>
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
