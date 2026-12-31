import { useEffect, useState } from "react";

import { api, errorMessage, type CheckResult } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Alert, AlertDescription } from "@/components/ui/alert";

const KIND_LABELS: Record<string, string> = {
  port: "TCP-порт",
  tls: "TLS-сертификат",
  "reality-sni": "REALITY SNI",
  dns: "DNS / UDP",
};

export function ChecksCard({ tick }: { tick: number }) {
  const [list, setList] = useState<CheckResult[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    api
      .checks()
      .then(({ checks }) => {
        setList(checks);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const run = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const res = await api.runChecks();
      setList(res.checks);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const clearHistory = async () => {
    if (!window.confirm("Очистить всю историю проверок? Это действие нельзя отменить.")) return;
    setError("");
    setNotice("");
    setClearing(true);
    try {
      await api.clearChecks();
      setList([]);
      setNotice("История проверок очищена.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setClearing(false);
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Проверки
          <InfoHint title="Проверки">
            Доступность TCP-портов, валидность TLS-цепочки, доступность SNI для REALITY и DNS для TUIC/Hysteria2. История
            последних проверок загружается при открытии панели; её можно очистить кнопкой ниже.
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
        <div className="flex flex-wrap gap-2">
          <Button onClick={run} disabled={busy || clearing}>
            {busy ? "Проверка…" : "Выполнить проверки"}
          </Button>
          <Button variant="outline" onClick={clearHistory} disabled={busy || clearing || list.length === 0}>
            {clearing ? "Очистка…" : "Очистить историю"}
          </Button>
        </div>
        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">Проверок ещё не было.</p>
        ) : (
          <>
          <div className="space-y-3 md:hidden">
            {list.map((c) => (
              <div key={c.id} className="rounded-lg border p-3 text-sm">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 font-medium">{KIND_LABELS[c.kind] ?? c.kind}</div>
                  <span
                    className={"shrink-0 text-xs font-medium " + (c.ok ? "" : "text-destructive")}
                  >
                    {c.ok ? "OK" : "ошибка"}
                  </span>
                </div>
                <div className="mt-1 text-xs text-muted-foreground">
                  {new Date(c.checked_at).toLocaleString("ru-RU")}
                </div>
                <div className="mt-1 font-mono text-xs break-all">{c.target}</div>
                {c.detail && <div className="mt-1 text-xs break-all text-muted-foreground">{c.detail}</div>}
              </div>
            ))}
          </div>
          <div className="hidden w-full max-w-full overflow-x-auto md:block">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">Время</th>
                  <th className="py-2 pr-3 font-medium">Проверка</th>
                  <th className="py-2 pr-3 font-medium">Цель</th>
                  <th className="py-2 pr-3 font-medium">Статус</th>
                  <th className="py-2 font-medium">Детали</th>
                </tr>
              </thead>
              <tbody>
                {list.map((c) => (
                  <tr key={c.id} className="border-b last:border-0">
                    <td className="py-2 pr-3 whitespace-nowrap text-muted-foreground">
                      {new Date(c.checked_at).toLocaleString("ru-RU")}
                    </td>
                    <td className="py-2 pr-3 whitespace-nowrap">{KIND_LABELS[c.kind] ?? c.kind}</td>
                    <td className="py-2 pr-3 font-mono text-xs break-all">{c.target}</td>
                    <td className={"py-2 pr-3 whitespace-nowrap font-medium " + (c.ok ? "" : "text-destructive")}>
                      {c.ok ? "OK" : "ошибка"}
                    </td>
                    <td className="py-2 text-xs break-all text-muted-foreground">{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
