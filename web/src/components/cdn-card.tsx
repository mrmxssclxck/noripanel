import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type Inbound, type InboundInput } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

const PROVIDERS = [
  { id: "cloudflare", label: "Cloudflare", hint: "Проксирование (оранжевое облако), SSL/TLS: Full (strict), поддержка WebSocket/HTTP2." },
  { id: "selectel", label: "Selectel CDN", hint: "Origin: HTTPS + свой домен/IP, включите передачу WebSocket и HTTP/2 на origin, отключите кэш для пути инбаунда." },
  { id: "yandex", label: "Yandex Cloud CDN", hint: "Origin group → ваш VPS, HTTPS на origin, включите WebSocket и длинные соединения для пути инбаунда." },
  { id: "timeweb", label: "Timeweb CDN", hint: "Origin: HTTPS, домен CDN с CNAME на Timeweb, WebSocket включён, кэш для пути инбаунда отключён." },
  { id: "mailcloud", label: "Mail Cloud CDN", hint: "Origin: HTTPS, домен CDN с CNAME/Mail Cloud, включите WebSocket/HTTP2 и отключите кэш для пути инбаунда." },
  { id: "other", label: "Другой CDN", hint: "Нужны: HTTPS на edge, передача WebSocket или HTTP/2 POST на origin, отключение кэша/буферизации для пути." },
];

const schema = z.object({
  name: z.string().trim().min(1, "Введите название"),
  protocol: z.enum(["vless-xhttp-tls", "vless-ws-tls"]),
  port: z.number({ error: "Введите порт" }).int("Целый порт").min(1, "Порт 1–65535").max(65535, "Порт 1–65535"),
  domain: z.string().trim().min(1, "Укажите origin-домен с сертификатом"),
  path: z
    .string()
    .trim()
    .regex(/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/, "Путь должен начинаться с / и содержать допустимые символы"),
  cdn_host: z.string().trim().min(1, "Укажите домен CDN (edge)"),
  cdn_port: z.number({ error: "Введите порт" }).int("Целый порт").min(1, "Порт 1–65535").max(65535, "Порт 1–65535"),
});

type Values = z.infer<typeof schema>;
const defaults: Values = {
  name: "",
  protocol: "vless-xhttp-tls",
  port: 8443,
  domain: "",
  path: "/cdn",
  cdn_host: "",
  cdn_port: 443,
};

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CdnCard({ tick, onChanged }: Props) {
  const [list, setList] = useState<Inbound[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [provider, setProvider] = useState("cloudflare");
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });
  const protocol = form.watch("protocol");
  const currentProvider = PROVIDERS.find((p) => p.id === provider) ?? PROVIDERS[0];

  useEffect(() => {
    api
      .inbounds()
      .then(({ inbounds }) =>
        setList((inbounds ?? []).filter((ib) => ib.protocol === "vless-xhttp-tls" || (ib.protocol === "vless-ws-tls" && ib.cdn_host))),
      )
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const payload: InboundInput = {
        name: values.name,
        protocol: values.protocol,
        port: values.port,
        domain: values.domain,
        path: values.path,
        cdn_host: values.cdn_host,
        cdn_port: values.cdn_port,
      };
      await api.createInbound(payload);
      form.reset({ ...defaults, protocol: values.protocol, domain: values.domain, port: values.port, cdn_port: values.cdn_port });
      setNotice(
        `CDN-инбаунд создан. В ${currentProvider.label} укажите origin https://${values.domain}:${values.port}, домен CDN ${values.cdn_host}, путь ${values.path}. Клиенты будут подключаться к ${values.cdn_host}:${values.cdn_port}.`,
      );
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  });

  const remove = async (ib: Inbound) => {
    if (!window.confirm(`Удалить CDN-инбаунд «${ib.name}»?`)) return;
    setError("");
    try {
      await api.deleteInbound(ib.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          CDN (VLESS + TLS)
          <InfoHint title="CDN-инбаунд">
            Инбаунд за HTTP(S)-CDN: Cloudflare, Selectel, Yandex Cloud, Timeweb, Mail Cloud и другими. Origin остаётся на
            VPS, клиенты подключаются к CDN-домену на порту 443.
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

        <div className="space-y-2 rounded-lg border p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Label>CDN-провайдер</Label>
            <InfoHint title={`CDN: ${currentProvider.label}`}>
              <span className="block">{currentProvider.hint}</span>
              <span className="mt-2 block">Порядок настройки:</span>
              <span className="mt-1 block space-y-1">
                <span className="block">1. Выпустите сертификат для origin-домена (вкладка «TLS-сертификаты» ниже) — DNS origin-домена должен указывать на этот VPS.</span>
                <span className="block">2. В CDN создайте ресурс/дистрибутив: origin = HTTPS + origin-домен и порт инбаунда, публичный домен CDN = поле «CDN-домен».</span>
                <span className="block">3. У CDN должен быть включён HTTPS на edge, передача WebSocket/HTTP2 на origin и отключён кэш/буферизация для пути инбаунда.</span>
                <span className="block">4. Для российских CDN обычно стабильнее VLESS + WS + TLS; XHTTP + TLS используйте, если CDN поддерживает HTTP/2 streaming POST.</span>
                <span className="block">5. Клиентская ссылка подписки будет указывать на CDN-домен и порт CDN; origin-порт наружу можно закрыть файрволом для CDN IP.</span>
              </span>
            </InfoHint>
          </div>
          <Select value={provider} onValueChange={setProvider}>
            <SelectTrigger className="sm:w-72">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PROVIDERS.map((p) => (
                <SelectItem key={p.id} value={p.id}>
                  {p.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {list.length > 0 && (
          <>
          <div className="space-y-3 md:hidden">
            {list.map((ib) => (
              <div key={ib.id} className="rounded-lg border p-3 text-sm">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 font-medium break-words">{ib.name}</div>
                  <span className="shrink-0 text-xs text-muted-foreground">
                    {ib.protocol === "vless-ws-tls" ? "WS + TLS" : "XHTTP + TLS"}
                  </span>
                </div>
                <dl className="mt-2 space-y-1 text-xs">
                  <div>
                    <dt className="inline text-muted-foreground">Origin: </dt>
                    <dd className="inline break-all">
                      {ib.domain}:{ib.port}
                    </dd>
                  </div>
                  <div>
                    <dt className="inline text-muted-foreground">CDN: </dt>
                    <dd className="inline break-all">
                      {ib.cdn_host ? `${ib.cdn_host}:${ib.cdn_port || 443}` : "—"}
                    </dd>
                  </div>
                  <div>
                    <dt className="inline text-muted-foreground">Путь: </dt>
                    <dd className="inline font-mono break-all">{ib.path}</dd>
                  </div>
                </dl>
                <div className="mt-3">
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
                  <th className="py-2 pr-3 font-medium">Origin</th>
                  <th className="py-2 pr-3 font-medium">CDN</th>
                  <th className="py-2 pr-3 font-medium">Путь</th>
                  <th className="py-2 font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {list.map((ib) => (
                  <tr key={ib.id} className="border-b last:border-0">
                    <td className="py-2 pr-3 font-medium">{ib.name}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">{ib.protocol === "vless-ws-tls" ? "WS + TLS" : "XHTTP + TLS"}</td>
                    <td className="py-2 pr-3">
                      {ib.domain}:{ib.port}
                    </td>
                    <td className="py-2 pr-3">
                      {ib.cdn_host || "—"}
                      {ib.cdn_host ? `:${ib.cdn_port || 443}` : ""}
                    </td>
                    <td className="py-2 pr-3 font-mono">{ib.path}</td>
                    <td className="py-2 text-right">
                      <Button size="sm" variant="ghost" onClick={() => remove(ib)}>
                        Удалить
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </>
        )}

        <form onSubmit={onSubmit} className="space-y-4 rounded-lg border p-4" noValidate>
          <div className="text-sm font-medium">Новый CDN-инбаунд</div>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <div className="space-y-2">
              <Label htmlFor="cdn-name">Название</Label>
              <Input id="cdn-name" placeholder="CDN" {...form.register("name")} />
              {form.formState.errors.name && (
                <p className="text-sm text-destructive">{form.formState.errors.name.message}</p>
              )}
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
                  <SelectItem value="vless-xhttp-tls">VLESS + XHTTP + TLS</SelectItem>
                  <SelectItem value="vless-ws-tls">VLESS + WS + TLS</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="cdn-domain">Origin-домен (с сертификатом)</Label>
              <Input id="cdn-domain" placeholder="origin.example.com" {...form.register("domain")} />
              {form.formState.errors.domain && (
                <p className="text-sm text-destructive">{form.formState.errors.domain.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="cdn-port">Origin-порт</Label>
              <Input id="cdn-port" type="number" min={1} max={65535} {...form.register("port", { valueAsNumber: true })} />
              {form.formState.errors.port && <p className="text-sm text-destructive">{form.formState.errors.port.message}</p>}
            </div>
            <div className="space-y-2">
              <Label htmlFor="cdn-host">CDN-домен (edge)</Label>
              <Input id="cdn-host" placeholder="cdn.example.com" {...form.register("cdn_host")} />
              {form.formState.errors.cdn_host && (
                <p className="text-sm text-destructive">{form.formState.errors.cdn_host.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="cdn-edge-port">CDN-порт</Label>
              <Input id="cdn-edge-port" type="number" min={1} max={65535} {...form.register("cdn_port", { valueAsNumber: true })} />
              {form.formState.errors.cdn_port && (
                <p className="text-sm text-destructive">{form.formState.errors.cdn_port.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="cdn-path">Путь</Label>
              <Input id="cdn-path" placeholder="/cdn" {...form.register("path")} />
              {form.formState.errors.path && <p className="text-sm text-destructive">{form.formState.errors.path.message}</p>}
            </div>
          </div>
          <Button type="submit" disabled={busy}>
            {busy ? "Создание…" : "Создать CDN-инбаунд"}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
