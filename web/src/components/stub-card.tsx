import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Alert, AlertDescription } from "@/components/ui/alert";

const MAX_HTML = 512 * 1024;

const schema = z.object({
  html: z
    .string()
    .max(MAX_HTML, "HTML-код слишком большой (максимум 512 КБ)")
    .refine((v) => v.trim().length > 0, "Введите HTML-код страницы"),
});

type Values = z.infer<typeof schema>;

type Props = {
  tick: number;
  onChanged: () => void;
};

export function StubCard({ tick, onChanged }: Props) {
  const [custom, setCustom] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { html: "" } });
  const html = form.watch("html");

  useEffect(() => {
    api
      .stubSettings()
      .then((s) => {
        setCustom(s.custom);
        form.reset({ html: s.html });
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick, form]);

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const saved = await api.saveStubSettings(values.html);
      setCustom(saved.custom);
      setNotice("Заглушка сайта сохранена. Изменения уже видны на главной странице.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  });

  const reset = async () => {
    if (!window.confirm("Вернуть стандартную заглушку сайта?")) return;
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const saved = await api.saveStubSettings("");
      setCustom(saved.custom);
      form.reset({ html: saved.html });
      setNotice("Восстановлена стандартная заглушка.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Заглушка сайта
          <InfoHint title="Заглушка сайта">
            HTML-страница, которая открывается по корню домена (<code>/</code>). Панель остаётся доступна только по
            секретному пути <code>/panel/&lt;код&gt;/</code>. Сейчас:{" "}
            <span className="font-semibold text-foreground">
              {custom ? "своя заглушка" : "стандартная заглушка"}
            </span>
            .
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

        <form onSubmit={onSubmit} className="space-y-3" noValidate>
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Label htmlFor="stub-html">HTML-код страницы</Label>
                <InfoHint title="HTML-заглушка">
                  Можно использовать HTML, CSS и встроенные стили. Внешние скрипты и ресурсы не подключаются из-за CSP
                  панели — размещайте стили внутри <code>&lt;style&gt;</code>. Пустое сохранение или кнопка сброса
                  возвращает стандартную страницу.
                </InfoHint>
              </div>
              <div className="flex items-center gap-3 text-xs text-muted-foreground">
                <a href="/" target="_blank" rel="noreferrer" className="underline underline-offset-2 hover:text-foreground">
                  Открыть сайт
                </a>
                <span>
                  {new Blob([html]).size.toLocaleString("ru-RU")} / {MAX_HTML.toLocaleString("ru-RU")} байт
                </span>
              </div>
            </div>
            <Textarea
              id="stub-html"
              spellCheck={false}
              className="min-h-[280px] font-mono text-sm leading-relaxed sm:min-h-[420px] sm:text-xs"
              placeholder="<!doctype html>…"
              {...form.register("html")}
            />
            {form.formState.errors.html && (
              <p className="text-sm text-destructive">{form.formState.errors.html.message}</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy}>
              {busy ? "Сохранение…" : "Сохранить заглушку"}
            </Button>
            <Button type="button" variant="outline" onClick={reset} disabled={busy || !custom}>
              Сбросить на стандартную
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
