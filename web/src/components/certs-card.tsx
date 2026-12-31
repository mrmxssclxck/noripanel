import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type Cert, type CertInput } from "@/lib/api";
import { formatDate } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z.object({
  domain: z.string().trim().min(1, "Введите домен или IP"),
  email: z.string().trim().optional(),
  kind: z.enum(["acme", "self", "fallback"]),
});

type Values = z.infer<typeof schema>;

const defaults: Values = { domain: "", email: "", kind: "acme" };

type Props = {
  tick: number;
  onChanged: () => void;
};

export function CertsCard({ tick, onChanged }: Props) {
  const [list, setList] = useState<Cert[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"" | "issue" | "renew" | "https">("");
  const [notice, setNotice] = useState("");
  const [https, setHttps] = useState<{ enabled: boolean; domain: string }>({ enabled: false, domain: "" });
  const [httpsDomain, setHttpsDomain] = useState("");

  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });
  const kind = form.watch("kind");

  useEffect(() => {
    api
      .certs()
      .then(({ certs }) => {
        setList(certs ?? []);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
    api
      .panelHTTPS()
      .then((h) => {
        setHttps(h);
        setHttpsDomain(h.domain);
      })
      .catch(() => {});
  }, [tick]);

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setBusy("issue");
    try {
      const payload: CertInput = {
        domain: values.domain,
        email: values.email || undefined,
        self_signed: values.kind === "self",
        fallback: values.kind === "fallback",
      };
      await api.issueCert(payload);
      form.reset(defaults);
      setNotice("Сертификат выпущен.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  });

  const renew = async () => {
    setError("");
    setNotice("");
    setBusy("renew");
    try {
      const res = await api.renewCerts();
      setNotice(`Продлено сертификатов: ${res.renewed}.`);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const remove = async (c: Cert) => {
    if (!window.confirm(`Удалить сертификат для «${c.domain}»?`)) return;
    setError("");
    try {
      await api.deleteCert(c.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const enableHttps = async () => {
    setError("");
    setNotice("");
    setBusy("https");
    try {
      await api.setPanelHTTPS(httpsDomain);
      setNotice(
        "HTTPS панели сохранён. Перезапустите nori serve — панель поднимется на HTTPS с этим сертификатом (например, --listen 0.0.0.0:443 --http-redirect :80).",
      );
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  const disableHttps = async () => {
    setError("");
    setNotice("");
    setBusy("https");
    try {
      await api.disablePanelHTTPS();
      setNotice("HTTPS панели отключён. После перезапуска nori serve панель снова будет слушать HTTP.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy("");
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          TLS-сертификаты
          <InfoHint title="TLS-сертификаты">
            Let's Encrypt по HTTP-01 (порт 80, нужен email) или самоподписанный сертификат. Истекающие продлеваются
            автоматически.
          </InfoHint>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-6">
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

        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">Сертификатов пока нет.</p>
        ) : (
          <>
          <div className="space-y-3 md:hidden">
            {list.map((c) => (
              <div key={c.id} className="rounded-lg border p-3 text-sm">
                <div className="font-medium break-all">{c.domain}</div>
                <div className="mt-1 text-xs text-muted-foreground">
                  {c.self_signed ? "самоподписанный" : "Let's Encrypt"} · до {formatDate(c.expires_at)}
                  {c.needs_renewal ? " · требует продления" : ""}
                </div>
                <div className="mt-3">
                  <Button size="sm" variant="ghost" onClick={() => remove(c)}>
                    Удалить
                  </Button>
                </div>
              </div>
            ))}
          </div>
          <div className="hidden w-full max-w-full overflow-x-auto md:block">
            <table className="w-full min-w-[560px] text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">Домен / IP</th>
                  <th className="py-2 pr-3 font-medium">Тип</th>
                  <th className="py-2 pr-3 font-medium">Действует до</th>
                  <th className="py-2 font-medium"></th>
                </tr>
              </thead>
              <tbody>
                {list.map((c) => (
                  <tr key={c.id} className="border-b last:border-0">
                    <td className="py-2 pr-3 font-medium break-all">{c.domain}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">{c.self_signed ? "самоподписанный" : "Let's Encrypt"}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">
                      {formatDate(c.expires_at)}
                      {c.needs_renewal ? " · требует продления" : ""}
                    </td>
                    <td className="py-2">
                      <div className="flex justify-end">
                        <Button size="sm" variant="ghost" onClick={() => remove(c)}>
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
          <div className="text-sm font-medium">Выпустить сертификат</div>
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="space-y-2">
              <Label htmlFor="cert-domain">Домен или IP</Label>
              <Input id="cert-domain" placeholder="example.com" {...form.register("domain")} />
              {form.formState.errors.domain && (
                <p className="text-sm text-destructive">{form.formState.errors.domain.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="cert-email">Email для ACME</Label>
              <Input id="cert-email" type="email" placeholder="admin@example.com" {...form.register("email")} />
            </div>
            <div className="space-y-2">
              <Label>Тип</Label>
              <Select
                value={kind}
                onValueChange={(v) => form.setValue("kind", v as Values["kind"], { shouldValidate: true })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="acme">Let's Encrypt (HTTP-01)</SelectItem>
                  <SelectItem value="fallback">Let's Encrypt с fallback</SelectItem>
                  <SelectItem value="self">Самоподписанный</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy !== ""}>
              {busy === "issue" ? "Выпуск…" : "Выпустить"}
            </Button>
            <Button type="button" variant="outline" onClick={renew} disabled={busy !== ""}>
              {busy === "renew" ? "Продление…" : "Продлить истекающие"}
            </Button>
          </div>
        </form>

        <div className="space-y-3 rounded-lg border p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            HTTPS панели
            <InfoHint title="HTTPS панели">
              Настройка применяется при запуске <code>nori serve --listen 0.0.0.0:443 --http-redirect :80</code>;
              продлённый сертификат подхватывается без перезапуска.
            </InfoHint>
          </div>
          <p className="text-sm text-muted-foreground">
            Сейчас: {https.enabled ? `включён — сертификат для ${https.domain}` : "выключен"}.
          </p>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-64">
              <Label>Сертификат из списка</Label>
              <Select value={httpsDomain} onValueChange={setHttpsDomain}>
                <SelectTrigger>
                  <SelectValue placeholder="Выберите сертификат" />
                </SelectTrigger>
                <SelectContent>
                  {list.map((c) => (
                    <SelectItem key={c.id} value={c.domain}>
                      {c.domain}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button
              type="button"
              onClick={enableHttps}
              disabled={busy !== "" || !list.some((c) => c.domain === httpsDomain)}
            >
              {busy === "https" ? "Сохранение…" : "Использовать для панели"}
            </Button>
            <Button type="button" variant="outline" onClick={disableHttps} disabled={busy !== "" || !https.enabled}>
              Отключить HTTPS
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
