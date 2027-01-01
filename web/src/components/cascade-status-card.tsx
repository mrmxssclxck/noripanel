import { useEffect, useState } from "react";

import { api, errorMessage, type CascadeStatus } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Alert, AlertDescription } from "@/components/ui/alert";

function StatusBadge({ status }: { status: CascadeStatus }) {
  const ok = status.configured && status.active;
  const label = !status.configured ? "не настроен" : ok ? "работает" : "не отвечает";
  return (
    <span
      className={
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-sans text-[11px] font-semibold " +
        (!status.configured
          ? "border-edge bg-glass-2 text-muted-foreground"
          : ok
            ? "border-primary/25 bg-primary/10 text-primary"
            : "border-destructive/40 bg-destructive/15 text-destructive")
      }
    >
      <span
        className={
          "size-1.5 rounded-full " +
          (!status.configured ? "bg-muted-foreground/60" : ok ? "bg-primary" : "bg-destructive")
        }
      />
      {label}
    </span>
  );
}

function InfoTile({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-[20px] border border-edge bg-glass-2 p-4">
      <div className="text-[11px] font-bold tracking-[0.08em] text-muted-foreground uppercase">{label}</div>
      <div className="mt-1.5 text-sm font-semibold break-words text-foreground">{value}</div>
      {sub && <div className="mt-1 text-xs text-muted-foreground break-words">{sub}</div>}
    </div>
  );
}

export function CascadeStatusCard({ tick }: { tick: number }) {
  const [status, setStatus] = useState<CascadeStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = () => {
    setBusy(true);
    api
      .cascadeStatus()
      .then((s) => {
        setStatus(s);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)))
      .finally(() => setBusy(false));
  };

  useEffect(() => {
    let alive = true;
    const tickLoad = () => {
      api
        .cascadeStatus()
        .then((s) => {
          if (!alive) return;
          setStatus(s);
          setError("");
        })
        .catch((err) => {
          if (alive) setError(errorMessage(err));
        });
    };
    tickLoad();
    const timer = window.setInterval(tickLoad, 15000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [tick]);

  const configured = !!status?.configured;
  const active = configured && !!status?.active;

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Каскад
          <InfoHint title="Схема каскада">
            Схема: Пользователь → RU-VPS → (SSH-туннель) → этот VPS с NoriPanel → интернет. На RU-сервере панель не
            нужна: он сам подключается по SSH к этому серверу, TCP-порты идут через SSH direct-tcpip, UDP — через
            локальный UDP-over-SSH агент панели.
          </InfoHint>
          {status && <StatusBadge status={status} />}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {!status && !error && <p className="text-sm text-muted-foreground">Проверка каскада…</p>}

        {status && !configured && (
          <p className="text-sm text-muted-foreground">
            Каскад не настроен. Укажите входной узел (RU) в разделе «Каскад», чтобы трафик шёл через RU-релей на этот
            сервер.
          </p>
        )}

        {status && configured && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <InfoTile
                label="Входной узел (RU)"
                value={status.entry_host}
                sub={`Пользователь → RU → SSH → ${status.target_host || "этот сервер"}`}
              />
              <InfoTile
                label="SSH-туннель"
                value={
                  status.ssh
                    ? status.ssh_connections > 0
                      ? `активен · соединений: ${status.ssh_connections}`
                      : "нет соединений с RU"
                    : "выключен"
                }
                sub={
                  status.ssh
                    ? status.agent_listening
                      ? `UDP-over-SSH агент слушает ${status.agent_addr}`
                      : "UDP-over-SSH агент не запущен"
                    : "ретрансляция без SSH"
                }
              />
              <div className="rounded-[20px] border border-edge bg-glass-2 p-4">
                <div className="text-[11px] font-bold tracking-[0.08em] text-muted-foreground uppercase">
                  Порты через RU-релей
                </div>
                {status.ports.length === 0 ? (
                  <div className="mt-2 text-xs text-muted-foreground">Нет включённых инбаундов с портами.</div>
                ) : (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {status.ports.map((p) => {
                      let cls = "border-edge bg-glass-2 text-muted-foreground";
                      let label = `${p.port}/${p.protocol}`;
                      if (p.checked) {
                        if (p.ok) {
                          cls = "border-primary/25 bg-primary/10 text-primary";
                          label = `${p.port}/${p.protocol} · OK${p.latency_ms ? ` ${p.latency_ms} мс` : ""}`;
                        } else {
                          cls = "border-destructive/40 bg-destructive/15 text-destructive";
                          label = `${p.port}/${p.protocol} · нет ответа`;
                        }
                      } else {
                        label = `${p.port}/${p.protocol} · UDP`;
                      }
                      return (
                        <span
                          key={`${p.protocol}-${p.port}`}
                          className={
                            "inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[11px] " + cls
                          }
                        >
                          {label}
                        </span>
                      );
                    })}
                  </div>
                )}
                <div className="mt-2 text-[11px] text-muted-foreground">
                  TCP-порты проверяются через RU-релей, UDP не проверяется.
                </div>
              </div>
            </div>

            {!active && (
              <Alert variant="destructive">
                <AlertDescription className="text-destructive">
                  Каскад не отвечает: проверьте, что на RU-сервере запущен сервис <code>nori-relay</code> и порты открыты
                  в файрволе и на роутере.
                </AlertDescription>
              </Alert>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>
                Проверено: {new Date(status.checked_at).toLocaleTimeString("ru-RU")} · автообновление каждые 15 с
              </span>
              <Button size="sm" variant="outline" onClick={load} disabled={busy}>
                {busy ? "Проверка…" : "Проверить сейчас"}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
