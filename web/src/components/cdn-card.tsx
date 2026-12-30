import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type Inbound, type InboundInput } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z.object({
  name: z.string().trim().min(1, "Введите название"),
  port: z.number({ error: "Введите порт" }).int("Целый порт").min(1, "Порт 1–65535").max(65535, "Порт 1–65535"),
  domain: z.string().trim().min(1, "Укажите домен с выпущенным сертификатом"),
  path: z
    .string()
    .trim()
    .regex(/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/, "Путь должен начинаться с / и содержать допустимые символы"),
});

type Values = z.infer<typeof schema>;
const defaults: Values = { name: "", port: 8443, domain: "", path: "/cdn" };

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CdnCard({ tick, onChanged }: Props) {
  const [list, setList] = useState<Inbound[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });

  useEffect(() => {
    api
      .inbounds()
      .then(({ inbounds }) => setList((inbounds ?? []).filter((ib) => ib.protocol === "vless-xhttp-tls")))
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const payload: InboundInput = {
        name: values.name,
        protocol: "vless-xhttp-tls",
        port: values.port,
        domain: values.domain,
        path: values.path,
      };
      await api.createInbound(payload);
      form.reset({ ...defaults, domain: values.domain, port: values.port });
      setNotice("CDN-инбаунд создан. Не забудьте направить DNS через CDN и настроить SSL/TLS режим Full (strict).");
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
    <>
      <Card className="md:col-span-2">
        <CardHeader>
          <CardTitle>CDN (VLESS + XHTTP + TLS)</CardTitle>
          <CardDescription>
            Инбаунд за Cloudflare и аналогами: TLS-сертификат на домен выпускается ниже, трафик идёт через CDN.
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
          <ol className="list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
            <li>Выпустите TLS-сертификат для домена (карточка «TLS-сертификаты» ниже) — A-запись должна указывать на этот VPS.</li>
            <li>В Cloudflare включите проксирование (оранжевое облако) и SSL/TLS mode: Full (strict).</li>
            <li>Создайте инбаунд XHTTP + TLS на порту 443/8443 (порт 443 панели не подойдёт, если HTTPS панели включён).</li>
            <li>В подписке клиент получит ссылку с доменом CDN; при желании закройте прямой доступ к origin по IP файрволом.</li>
          </ol>

          {list.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">Название</th>
                    <th className="py-2 pr-3 font-medium">Домен</th>
                    <th className="py-2 pr-3 font-medium">Порт</th>
                    <th className="py-2 pr-3 font-medium">Путь</th>
                    <th className="py-2 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((ib) => (
                    <tr key={ib.id} className="border-b last:border-0">
                      <td className="py-2 pr-3 font-medium">{ib.name}</td>
                      <td className="py-2 pr-3">{ib.domain}</td>
                      <td className="py-2 pr-3 font-mono">{ib.port}</td>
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
          )}

          <form onSubmit={onSubmit} className="space-y-4 rounded-lg border p-4" noValidate>
            <div className="text-sm font-medium">Новый CDN-инбаунд</div>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-2">
                <Label htmlFor="cdn-name">Название</Label>
                <Input id="cdn-name" placeholder="CDN XHTTP" {...form.register("name")} />
                {form.formState.errors.name && (
                  <p className="text-sm text-destructive">{form.formState.errors.name.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="cdn-domain">Домен (с сертификатом)</Label>
                <Input id="cdn-domain" placeholder="vpn.example.com" {...form.register("domain")} />
                {form.formState.errors.domain && (
                  <p className="text-sm text-destructive">{form.formState.errors.domain.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="cdn-port">Порт</Label>
                <Input id="cdn-port" type="number" min={1} max={65535} {...form.register("port", { valueAsNumber: true })} />
                {form.formState.errors.port && (
                  <p className="text-sm text-destructive">{form.formState.errors.port.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="cdn-path">Путь</Label>
                <Input id="cdn-path" placeholder="/cdn" {...form.register("path")} />
                {form.formState.errors.path && (
                  <p className="text-sm text-destructive">{form.formState.errors.path.message}</p>
                )}
              </div>
            </div>
            <Button type="submit" disabled={busy}>
              {busy ? "Создание…" : "Создать CDN-инбаунд"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </>
  );
}
