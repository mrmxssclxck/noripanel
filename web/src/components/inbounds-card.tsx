import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type Inbound, type InboundInput } from "@/lib/api";
import { formatBytes, PROTOCOL_LABELS } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

const TLS_PROTOCOLS = ["vless-ws-tls", "vless-xhttp-tls", "trojan-grpc-tls", "vmess-ws-tls", "tuic-v5", "hysteria2", "naive", "masque"];

const schema = z
  .object({
    name: z.string().trim().min(1, "Введите название"),
    protocol: z.enum([
      "vless-reality",
      "vless-xhttp-reality",
      "vless-xhttp-tls",
      "vless-ws-tls",
      "trojan-grpc-tls",
      "vmess-ws-tls",
      "tuic-v5",
      "hysteria2",
      "naive",
      "masque",
      "shadowsocks-2022",
      "mtproto",
      "mieru",
      "amneziawg",
      "amneziawg-3.1",
    ]),
    port: z.number({ error: "Введите порт" }).int("Целый порт").min(1, "Порт 1–65535").max(65535, "Порт 1–65535"),
    sni: z.string().trim().optional(),
    dest: z.string().trim().optional(),
    path: z.string().trim().optional(),
    domain: z.string().trim().optional(),
    service_name: z.string().trim().optional(),
    congestion: z.enum(["bbr", "cubic", "new_reno"]),
    up_mbps: z.number({ error: "Введите число" }).min(0, "Не меньше 0").max(10000, "Не больше 10000"),
    down_mbps: z.number({ error: "Введите число" }).min(0, "Не меньше 0").max(10000, "Не больше 10000"),
    method: z.enum(["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"]),
    transport: z.enum(["both", "tcp", "udp"]),
  })
  .superRefine((v, ctx) => {
    if (TLS_PROTOCOLS.includes(v.protocol) && !v.domain) {
      ctx.addIssue({ code: "custom", path: ["domain"], message: "Укажите домен с выпущенным сертификатом" });
    }
  });

type Values = z.infer<typeof schema>;

const defaults: Values = {
  name: "",
  protocol: "vless-reality",
  port: 8443,
  sni: "",
  dest: "",
  path: "",
  domain: "",
  service_name: "",
  congestion: "bbr",
  up_mbps: 0,
  down_mbps: 0,
  method: "2022-blake3-aes-128-gcm",
  transport: "both",
};

function infoLine(ib: Inbound): string {
  if (ib.protocol === "masque") return `${ib.domain ?? ""}${ib.address ? ` · ${ib.address}` : ""}`;
  if (ib.address) return `${ib.address} · UDP`;
  if (ib.transport) return ib.transport === "both" ? "TCP + UDP" : ib.transport.toUpperCase();
  if (ib.domain) return `${ib.domain}${ib.path ? ` · ${ib.path}` : ""}`;
  if (ib.method) return ib.method;
  if (ib.sni) return `${ib.sni}${ib.dest ? ` → ${ib.dest}` : ""}${ib.path ? ` · ${ib.path}` : ""}`;
  return "";
}

type Props = {
  tick: number;
  onChanged: () => void;
};

export function InboundsCard({ tick, onChanged }: Props) {
  const [list, setList] = useState<Inbound[]>([]);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [routing, setRouting] = useState({ block_private_ips: true, block_ads: false, direct_geoip: "" });
  const [routingNotice, setRoutingNotice] = useState("");

  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });
  const protocol = form.watch("protocol");

  useEffect(() => {
    api
      .inbounds()
      .then(({ inbounds }) => {
        setList(inbounds);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
    api
      .routingSettings()
      .then(setRouting)
      .catch(() => {});
  }, [tick]);

  const saveRouting = async () => {
    setError("");
    setRoutingNotice("");
    const parsed = z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^([a-z]{2})?$/, "Код страны — 2 латинские буквы или пусто")
      .safeParse(routing.direct_geoip);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Проверьте код страны");
      return;
    }
    try {
      const saved = await api.saveRoutingSettings({ ...routing, direct_geoip: parsed.data });
      setRouting(saved);
      setRoutingNotice("Правила маршрутизации сохранены и применены.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      const payload: InboundInput = { name: values.name, protocol: values.protocol, port: values.port };
      if (values.protocol === "vless-reality" || values.protocol === "vless-xhttp-reality") {
        if (values.sni) payload.sni = values.sni;
        if (values.dest) payload.dest = values.dest;
        if (values.protocol === "vless-xhttp-reality" && values.path) payload.path = values.path;
      } else if (values.protocol === "mtproto") {
        if (values.domain) payload.domain = values.domain;
      } else if (values.protocol === "mieru") {
        payload.transport = values.transport;
      } else if (TLS_PROTOCOLS.includes(values.protocol)) {
        payload.domain = values.domain;
        if ((values.protocol === "vless-ws-tls" || values.protocol === "vless-xhttp-tls" || values.protocol === "vmess-ws-tls") && values.path) {
          payload.path = values.path;
        }
        if (values.protocol === "trojan-grpc-tls") payload.service_name = values.service_name || undefined;
        if (values.protocol === "tuic-v5") payload.congestion = values.congestion;
        if (values.protocol === "hysteria2") {
          payload.up_mbps = values.up_mbps || 0;
          payload.down_mbps = values.down_mbps || 0;
        }
      } else {
        payload.method = values.method;
      }
      await api.createInbound(payload);
      form.reset(defaults);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  const createRecommended = async () => {
    setError("");
    setSubmitting(true);
    try {
      const set: InboundInput[] = [
        { name: "Reality", protocol: "vless-reality", port: 8443 },
        { name: "XHTTP Reality", protocol: "vless-xhttp-reality", port: 2053 },
        { name: "Shadowsocks 2022", protocol: "shadowsocks-2022", port: 8388 },
      ];
      for (const item of set) {
        await api.createInbound(item);
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
      onChanged();
    }
  };

  const toggle = async (ib: Inbound) => {
    setError("");
    try {
      await api.updateInbound(ib.id, { enabled: !ib.enabled });
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const remove = async (ib: Inbound) => {
    if (!window.confirm(`Удалить инбаунд «${ib.name}»?`)) return;
    setError("");
    try {
      await api.deleteInbound(ib.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const nameErr = form.formState.errors.name?.message;
  const portErr = form.formState.errors.port?.message;
  const domainErr = form.formState.errors.domain?.message;

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Инбаунды
          <InfoHint title="Инбаунды">
            Протоколы Xray, sing-box и mtg. Изменения проверяются и применяются перезапуском соответствующего ядра.
          </InfoHint>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-6">
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}

        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">Инбаундов пока нет.</p>
        ) : (
          <>
          <div className="space-y-3 md:hidden">
            {list.map((ib) => (
              <div key={ib.id} className="rounded-lg border p-3 text-sm">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 font-medium break-words">{ib.name}</div>
                  <span className="shrink-0 font-mono text-xs text-muted-foreground">{ib.port}</span>
                </div>
                <div className="mt-1 text-xs text-muted-foreground break-words">
                  {PROTOCOL_LABELS[ib.protocol] ?? ib.protocol}
                  {infoLine(ib) ? ` · ${infoLine(ib)}` : ""}
                </div>
                <div className="mt-1 text-xs text-muted-foreground">
                  Трафик: {formatBytes(ib.traffic_up + ib.traffic_down)}
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" onClick={() => toggle(ib)}>
                    {ib.enabled ? "Выключить" : "Включить"}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => remove(ib)}>
                    Удалить
                  </Button>
                </div>
              </div>
            ))}
          </div>
          <div className="hidden w-full max-w-full overflow-x-auto md:block">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">Название</th>
                  <th className="py-2 pr-3 font-medium">Протокол</th>
                  <th className="py-2 pr-3 font-medium">Порт</th>
                  <th className="py-2 pr-3 font-medium">Параметры</th>
                  <th className="py-2 pr-3 font-medium">Трафик</th>
                  <th className="py-2 font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {list.map((ib) => (
                  <tr key={ib.id} className="border-b last:border-0">
                    <td className="py-2 pr-3 font-medium">{ib.name}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">{PROTOCOL_LABELS[ib.protocol] ?? ib.protocol}</td>
                    <td className="py-2 pr-3 font-mono">{ib.port}</td>
                    <td className="py-2 pr-3 break-all text-muted-foreground">{infoLine(ib)}</td>
                    <td className="py-2 pr-3 whitespace-nowrap text-muted-foreground">
                      {formatBytes(ib.traffic_up + ib.traffic_down)}
                    </td>
                    <td className="py-2">
                      <div className="flex justify-end gap-2">
                        <Button size="sm" variant="outline" onClick={() => toggle(ib)}>
                          {ib.enabled ? "Выключить" : "Включить"}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(ib)}>
                          Удалить
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </>
        )}

        <form onSubmit={onSubmit} className="space-y-4 rounded-lg border p-4" noValidate>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-medium">Новый инбаунд</div>
            <Button type="button" size="sm" variant="outline" onClick={createRecommended} disabled={submitting}>
              Создать рекомендуемый набор
            </Button>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-2 xl:grid-cols-3">
            <div className="space-y-2">
              <Label htmlFor="ib-name">Название</Label>
              <Input id="ib-name" placeholder="Например, Reality 443" {...form.register("name")} />
              {nameErr && <p className="text-sm text-destructive">{nameErr}</p>}
            </div>
            <div className="space-y-2">
              <Label>Протокол</Label>
              <Select
                value={protocol}
                onValueChange={(v) => form.setValue("protocol", v as Values["protocol"], { shouldValidate: true })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(PROTOCOL_LABELS).map(([value, label]) => (
                    <SelectItem key={value} value={value}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="ib-port">Порт</Label>
              <Input id="ib-port" type="number" min={1} max={65535} {...form.register("port", { valueAsNumber: true })} />
              {portErr && <p className="text-sm text-destructive">{portErr}</p>}
            </div>

            {(protocol === "vless-reality" || protocol === "vless-xhttp-reality") && (
              <>
                <div className="space-y-2">
                  <Label htmlFor="ib-sni">SNI (маскировочный домен)</Label>
                  <Input id="ib-sni" placeholder="www.microsoft.com" {...form.register("sni")} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="ib-dest">Dest (host:port)</Label>
                  <Input id="ib-dest" placeholder="по умолчанию SNI:443" {...form.register("dest")} />
                </div>
              </>
            )}
            {(protocol === "vless-xhttp-reality" ||
              protocol === "vless-xhttp-tls" ||
              protocol === "vless-ws-tls" ||
              protocol === "vmess-ws-tls") && (
              <div className="space-y-2">
                <Label htmlFor="ib-path">Путь</Label>
                <Input
                  id="ib-path"
                  placeholder={protocol === "vless-ws-tls" || protocol === "vmess-ws-tls" ? "/ws" : "/xhttp"}
                  {...form.register("path")}
                />
              </div>
            )}
            {TLS_PROTOCOLS.includes(protocol) && (
              <div className="space-y-2">
                <Label htmlFor="ib-domain">Домен (с сертификатом)</Label>
                <Input id="ib-domain" placeholder="mrmxssclxck.mooo.com" {...form.register("domain")} />
                {domainErr && <p className="text-sm text-destructive">{domainErr}</p>}
              </div>
            )}
            {protocol === "mtproto" && (
              <div className="space-y-2">
                <Label htmlFor="ib-domain">FakeTLS-домен (маскировка)</Label>
                <Input id="ib-domain" placeholder="www.cloudflare.com" {...form.register("domain")} />
              </div>
            )}
            {protocol === "tuic-v5" && (
              <div className="space-y-2">
                <Label>Congestion control</Label>
                <Select
                  value={form.watch("congestion")}
                  onValueChange={(v) => form.setValue("congestion", v as Values["congestion"], { shouldValidate: true })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="bbr">bbr</SelectItem>
                    <SelectItem value="cubic">cubic</SelectItem>
                    <SelectItem value="new_reno">new_reno</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
            {protocol === "hysteria2" && (
              <>
                <div className="space-y-2">
                  <Label htmlFor="ib-up">Up Mbps (0 — без ограничения)</Label>
                  <Input id="ib-up" type="number" min={0} max={10000} {...form.register("up_mbps", { valueAsNumber: true })} />
                  {form.formState.errors.up_mbps && (
                    <p className="text-sm text-destructive">{form.formState.errors.up_mbps.message}</p>
                  )}
                </div>
                <div className="space-y-2">
                  <Label htmlFor="ib-down">Down Mbps (0 — без ограничения)</Label>
                  <Input id="ib-down" type="number" min={0} max={10000} {...form.register("down_mbps", { valueAsNumber: true })} />
                  {form.formState.errors.down_mbps && (
                    <p className="text-sm text-destructive">{form.formState.errors.down_mbps.message}</p>
                  )}
                </div>
              </>
            )}
            {protocol === "mieru" && (
              <div className="space-y-2">
                <Label>Транспорт Mieru</Label>
                <Select
                  value={form.watch("transport")}
                  onValueChange={(v) => form.setValue("transport", v as Values["transport"], { shouldValidate: true })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="both">TCP + UDP (рекомендуется)</SelectItem>
                    <SelectItem value="tcp">только TCP</SelectItem>
                    <SelectItem value="udp">только UDP</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
            {protocol === "shadowsocks-2022" && (
              <div className="space-y-2">
                <Label>Шифр</Label>
                <Select
                  value={form.watch("method")}
                  onValueChange={(v) => form.setValue("method", v as Values["method"], { shouldValidate: true })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</SelectItem>
                    <SelectItem value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
          <Button type="submit" disabled={submitting}>
            {submitting ? "Создание и проверка…" : "Создать инбаунд"}
          </Button>
        </form>

        <div className="space-y-3 rounded-lg border p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            Маршрутизация и блокировки
            <InfoHint title="Маршрутизация">
              GeoIP/GeoSite требуют geoip.dat и geosite.dat в каталоге ядер (устанавливаются вместе с Xray: nori core
              install xray). На сервере правило <code>geoip:ru → direct</code> выпускает трафик из этого VPS (IP остаётся
              IP VPS). Для split-tunneling на устройстве правила также добавляются в клиентские профили Clash/Mihomo и
              Xray (<code>?format=clash</code>, <code>?format=xray</code>). Если настроен каскад (указан входной узел RU),
              клиентские профили всегда отправляют российские адреса напрямую с устройства, а остальной трафик — через
              RU-релей на этот VPS (Финляндия); настройка «GeoIP напрямую» в этом режиме не учитывается. Без каскада
              действуют правила маршрутизации выше. Для Hysteria2/TUIC/Naive/MASQUE серверные geo-правила не применяются;
              в Happ/v2rayNG маршрутизацию нужно включить в настройках приложения.
            </InfoHint>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={routing.block_private_ips}
                onChange={(e) => setRouting({ ...routing, block_private_ips: e.target.checked })}
              />
              Блокировать приватные IP (anti-SSRF/LAN)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={routing.block_ads}
                onChange={(e) => setRouting({ ...routing, block_ads: e.target.checked })}
              />
              Блокировать рекламу (geosite:category-ads-all)
            </label>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-56">
              <Label htmlFor="direct-geo">GeoIP напрямую (код страны)</Label>
              <Input
                id="direct-geo"
                placeholder="ru"
                value={routing.direct_geoip}
                onChange={(e) => setRouting({ ...routing, direct_geoip: e.target.value })}
              />
            </div>
            <Button type="button" variant="outline" onClick={saveRouting}>
              Сохранить маршрутизацию
            </Button>
          </div>
          {routingNotice && <p className="text-sm text-muted-foreground">{routingNotice}</p>}
        </div>
      </CardContent>
    </Card>
  );
}
