import { useEffect, useState } from "react";

import { api, errorMessage, type SystemMetrics } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";

function formatUptime(total: number): string {
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const parts: string[] = [];
  if (d) parts.push(`${d} д`);
  if (h) parts.push(`${h} ч`);
  if (m || parts.length === 0) parts.push(`${m} мин`);
  return parts.join(" ");
}

function usage(used: number, total: number): string {
  if (!total) return "—";
  return `${Math.round((used / total) * 100)}%`;
}

export function SystemCard({ tick }: { tick: number }) {
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .system()
        .then((m) => {
          if (alive) {
            setMetrics(m);
            setError("");
          }
        })
        .catch((err) => {
          if (alive) setError(errorMessage(err));
        });
    load();
    const timer = window.setInterval(load, 4000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [tick]);

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle>Ресурсы сервера</CardTitle>
        <CardDescription>CPU, память, диск и сеть обновляются каждые 4 секунды.</CardDescription>
      </CardHeader>
      <CardContent>
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {!metrics && !error && <p className="text-sm text-muted-foreground">Загрузка…</p>}
        {metrics && (
          <div className="grid grid-cols-2 gap-4 text-sm sm:grid-cols-3 lg:grid-cols-3 xl:grid-cols-5">
            <div className="space-y-0.5">
              <div className="text-muted-foreground">CPU</div>
              <div className="font-medium">
                {metrics.cpu_percent.toFixed(1)}% · {metrics.cpu_cores} ядер
              </div>
              <div className="text-xs text-muted-foreground">load avg: {metrics.load1.toFixed(2)}</div>
            </div>
            <div className="space-y-0.5">
              <div className="text-muted-foreground">Память</div>
              <div className="font-medium">
                {formatBytes(metrics.mem_used)} / {formatBytes(metrics.mem_total)}
              </div>
              <div className="text-xs text-muted-foreground">{usage(metrics.mem_used, metrics.mem_total)}</div>
            </div>
            <div className="space-y-0.5">
              <div className="text-muted-foreground">Диск /</div>
              <div className="font-medium">
                {formatBytes(metrics.disk_used)} / {formatBytes(metrics.disk_total)}
              </div>
              <div className="text-xs text-muted-foreground">{usage(metrics.disk_used, metrics.disk_total)}</div>
            </div>
            <div className="space-y-0.5">
              <div className="text-muted-foreground">Сеть</div>
              <div className="font-medium">
                ↓ {formatBytes(metrics.net_rx_rate)}/с · ↑ {formatBytes(metrics.net_tx_rate)}/с
              </div>
              <div className="text-xs text-muted-foreground">по всем интерфейсам</div>
            </div>
            <div className="space-y-0.5">
              <div className="text-muted-foreground">Аптайм</div>
              <div className="font-medium">{formatUptime(metrics.uptime_seconds)}</div>
              <div className="text-xs text-muted-foreground break-all">{metrics.hostname}</div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
