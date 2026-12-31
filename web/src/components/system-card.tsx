import { useEffect, useId, useState } from "react";

import { api, errorMessage, type SystemMetrics } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Alert, AlertDescription } from "@/components/ui/alert";

const HISTORY_KEY = "nori-sys-history-v1";
const MAX_POINTS = 60;

type Sample = {
  t: number;
  cpu: number;
  mem: number;
  disk: number;
  rx: number;
  tx: number;
  load: number;
};

function loadHistory(): Sample[] {
  try {
    const raw = window.sessionStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Sample[];
    if (!Array.isArray(parsed)) return [];
    const cutoff = Date.now() - 15 * 60 * 1000;
    return parsed
      .filter(
        (s) =>
          s &&
          typeof s.t === "number" &&
          s.t >= cutoff &&
          Number.isFinite(s.cpu) &&
          Number.isFinite(s.mem) &&
          Number.isFinite(s.disk) &&
          Number.isFinite(s.rx) &&
          Number.isFinite(s.tx),
      )
      .slice(-MAX_POINTS);
  } catch {
    return [];
  }
}

function saveHistory(samples: Sample[]) {
  try {
    window.sessionStorage.setItem(HISTORY_KEY, JSON.stringify(samples));
  } catch {
    // Storage can be unavailable in private mode; charts still work in memory.
  }
}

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

function percent(used: number, total: number): number {
  if (!total) return 0;
  return Math.min(100, Math.max(0, (used / total) * 100));
}

function niceBytes(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 1024;
  const exponent = Math.floor(Math.log(value) / Math.log(1024));
  const base = Math.pow(1024, Math.max(0, exponent));
  const fraction = value / base;
  const nice = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 4 ? 4 : fraction <= 8 ? 8 : 16;
  return nice * base;
}

function spanLabel(count: number): string {
  if (count <= 1) return "сбор данных…";
  const seconds = (count - 1) * 4;
  if (seconds < 60) return `−${seconds} с`;
  return `−${Math.round(seconds / 60)} мин`;
}

type Series = {
  values: number[];
  color: string;
  label?: string;
  fill?: boolean;
};

type ResourceChartProps = {
  title: string;
  value: string;
  subtitle?: string;
  series: Series[];
  max: number;
  min?: number;
  legend?: { color: string; label: string; value: string }[];
  maxLabel?: string;
};

function ResourceChart({ title, value, subtitle, series, max, min = 0, legend, maxLabel }: ResourceChartProps) {
  const gid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const W = 320;
  const H = 100;
  const span = Math.max(max - min, 1e-9);
  const count = Math.max(...series.map((s) => s.values.length), 1);

  const buildPoints = (values: number[]) => {
    if (values.length === 0) return [];
    if (values.length === 1) {
      const y = H - ((Math.min(Math.max(values[0], min), max) - min) / span) * H;
      return [
        { x: 0, y },
        { x: W, y },
      ];
    }
    return values.map((v, i) => ({
      x: (i / (values.length - 1)) * W,
      y: H - ((Math.min(Math.max(v, min), max) - min) / span) * H,
    }));
  };

  return (
    <div className="flex flex-col rounded-[20px] border border-edge bg-glass-2 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-foreground">{title}</div>
          {subtitle && <div className="mt-0.5 text-xs text-muted-foreground">{subtitle}</div>}
        </div>
        <div className="shrink-0 text-right">
          <div className="font-display text-[19px] leading-none tracking-tight text-foreground">{value}</div>
          {maxLabel && <div className="mt-1 text-[11px] text-muted-foreground">макс {maxLabel}</div>}
        </div>
      </div>

      {legend && legend.length > 0 && (
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {legend.map((item) => (
            <span key={item.label} className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[3px]" style={{ backgroundColor: item.color }} />
              {item.label} <span className="text-foreground">{item.value}</span>
            </span>
          ))}
        </div>
      )}

      <div className="relative mt-3">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          className="block h-[112px] w-full"
          role="img"
          aria-label={`График: ${title}`}
        >
          <defs>
            {series.map((s, i) =>
              s.fill ? (
                <linearGradient key={i} id={`${gid}-${i}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.color} stopOpacity="0.34" />
                  <stop offset="100%" stopColor={s.color} stopOpacity="0" />
                </linearGradient>
              ) : null,
            )}
          </defs>
          {[0.25, 0.5, 0.75].map((k) => (
            <line
              key={k}
              x1="0"
              x2={W}
              y1={H * k}
              y2={H * k}
              stroke="var(--edge)"
              strokeOpacity="0.55"
              strokeDasharray="3 4"
              vectorEffect="non-scaling-stroke"
            />
          ))}
          {series.map((s, i) => {
            const points = buildPoints(s.values);
            if (points.length === 0) return null;
            const line = points.map((p, idx) => `${idx === 0 ? "M" : "L"}${p.x.toFixed(2)},${p.y.toFixed(2)}`).join(" ");
            const area =
              s.fill && points.length > 1
                ? `${line} L${points[points.length - 1].x.toFixed(2)},${H} L${points[0].x.toFixed(2)},${H} Z`
                : "";
            return (
              <g key={i}>
                {area && <path d={area} fill={`url(#${gid}-${i})`} />}
                <path
                  d={line}
                  fill="none"
                  stroke={s.color}
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                />
              </g>
            );
          })}
        </svg>
        <span className="pointer-events-none absolute bottom-0 left-0 text-[10px] text-muted-foreground/70">0</span>
      </div>

      <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground/70">
        <span>{spanLabel(count)}</span>
        <span>сейчас</span>
      </div>
    </div>
  );
}

function StatTile({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-[20px] border border-edge bg-glass-2 p-4">
      <div className="text-[11px] font-bold tracking-[0.08em] text-muted-foreground uppercase">{label}</div>
      <div className="mt-1.5 font-display text-[22px] leading-none tracking-tight text-foreground">{value}</div>
      {sub && <div className="mt-1.5 text-xs text-muted-foreground">{sub}</div>}
    </div>
  );
}

export function SystemCard({ tick }: { tick: number }) {
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [history, setHistory] = useState<Sample[]>(() => loadHistory());
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .system()
        .then((m) => {
          if (!alive) return;
          setMetrics(m);
          setError("");
          setHistory((prev) => {
            const now = Date.now();
            const last = prev[prev.length - 1];
            if (last && now - last.t < 1500) return prev;
            const sample: Sample = {
              t: now,
              cpu: Math.min(100, Math.max(0, m.cpu_percent)),
              mem: percent(m.mem_used, m.mem_total),
              disk: percent(m.disk_used, m.disk_total),
              rx: m.net_rx_rate,
              tx: m.net_tx_rate,
              load: m.load1,
            };
            const next = [...prev, sample].slice(-MAX_POINTS);
            saveHistory(next);
            return next;
          });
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

  const cpuValues = history.map((s) => s.cpu);
  const memValues = history.map((s) => s.mem);
  const diskValues = history.map((s) => s.disk);
  const rxValues = history.map((s) => s.rx);
  const txValues = history.map((s) => s.tx);
  const netPeak = Math.max(...rxValues, ...txValues, 0);
  const netMax = niceBytes(netPeak * 1.1);

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Ресурсы сервера
          <InfoHint title="Ресурсы сервера">
            CPU, память, диск и сеть — живые графики за последние 4 минуты, обновление каждые 4 секунды. История хранится
            в пределах сессии браузера.
          </InfoHint>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {!metrics && !error && <p className="text-sm text-muted-foreground">Загрузка…</p>}
        {metrics && (
          <>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
              <StatTile
                label="CPU"
                value={`${metrics.cpu_percent.toFixed(1)}%`}
                sub={`${metrics.cpu_cores} ядер · load ${metrics.load1.toFixed(2)}`}
              />
              <StatTile
                label="Память"
                value={`${Math.round(percent(metrics.mem_used, metrics.mem_total))}%`}
                sub={`${formatBytes(metrics.mem_used)} / ${formatBytes(metrics.mem_total)}`}
              />
              <StatTile
                label="Диск /"
                value={`${Math.round(percent(metrics.disk_used, metrics.disk_total))}%`}
                sub={`${formatBytes(metrics.disk_used)} / ${formatBytes(metrics.disk_total)}`}
              />
              <StatTile
                label="Сеть"
                value={`↓ ${formatBytes(metrics.net_rx_rate)}/с`}
                sub={`↑ ${formatBytes(metrics.net_tx_rate)}/с · все интерфейсы`}
              />
              <StatTile label="Аптайм" value={formatUptime(metrics.uptime_seconds)} sub={metrics.hostname} />
            </div>

            <div className="grid gap-3 lg:grid-cols-2">
              <ResourceChart
                title="Загрузка CPU"
                subtitle={`${metrics.cpu_cores} ядер · load avg ${metrics.load1.toFixed(2)}`}
                value={`${metrics.cpu_percent.toFixed(1)}%`}
                max={100}
                maxLabel="100%"
                series={[{ values: cpuValues, color: "var(--primary)", fill: true }]}
              />
              <ResourceChart
                title="Память"
                subtitle={`${formatBytes(metrics.mem_used)} из ${formatBytes(metrics.mem_total)}`}
                value={`${Math.round(percent(metrics.mem_used, metrics.mem_total))}%`}
                max={100}
                maxLabel="100%"
                series={[{ values: memValues, color: "#38d6c4", fill: true }]}
              />
              <ResourceChart
                title="Диск /"
                subtitle={`${formatBytes(metrics.disk_used)} из ${formatBytes(metrics.disk_total)}`}
                value={`${Math.round(percent(metrics.disk_used, metrics.disk_total))}%`}
                max={100}
                maxLabel="100%"
                series={[{ values: diskValues, color: "#a3e635", fill: true }]}
              />
              <ResourceChart
                title="Сетевой трафик"
                subtitle="входящий и исходящий, по всем интерфейсам"
                value={`${formatBytes(metrics.net_rx_rate + metrics.net_tx_rate)}/с`}
                max={netMax}
                maxLabel={`${formatBytes(netMax)}/с`}
                legend={[
                  { color: "var(--primary)", label: "↓ вх.", value: `${formatBytes(metrics.net_rx_rate)}/с` },
                  { color: "#ffc15a", label: "↑ исх.", value: `${formatBytes(metrics.net_tx_rate)}/с` },
                ]}
                series={[
                  { values: rxValues, color: "var(--primary)" },
                  { values: txValues, color: "#ffc15a" },
                ]}
              />
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
