import { useEffect, useState } from "react";
import { z } from "zod";

import { api, errorMessage, type TelegramConfig } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z
  .object({
    token: z.string().trim(),
    chats: z.string().trim(),
  })
  .superRefine((v, ctx) => {
    if (v.chats && !v.chats.split(/[\s,]+/).every((c) => /^-?\d+$/.test(c))) {
      ctx.addIssue({ code: "custom", path: ["chats"], message: "chat_id — числа через запятую или пробел" });
    }
  });

type Props = {
  tick: number;
  onChanged: () => void;
};

export function TelegramCard({ tick, onChanged }: Props) {
  const [cfg, setCfg] = useState<TelegramConfig | null>(null);
  const [token, setToken] = useState("");
  const [chats, setChats] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .telegramSettings()
      .then((c) => {
        setCfg(c);
        setToken(c.token);
        setChats(c.chat_ids.join(", "));
      })
      .catch((err) => setError(errorMessage(err)));
  }, [tick]);

  const save = async (enabled: boolean) => {
    setError("");
    setNotice("");
    const parsed = schema.safeParse({ token, chats });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Проверьте поля");
      return;
    }
    setBusy(true);
    try {
      const body: TelegramConfig = {
        enabled,
        token: parsed.data.token,
        chat_ids: parsed.data.chats.split(/[\s,]+/).filter(Boolean),
      };
      const saved = await api.saveTelegramSettings(body);
      setCfg(saved);
      setNotice(enabled ? "Telegram-бот включён." : "Настройки сохранены, бот выключен.");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await api.testTelegram();
      setNotice("Тестовое сообщение отправлено.");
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
          Telegram-бот
          <InfoHint title="Telegram-бот">
            Уведомления: вход в панель, перезапуск Xray после падения, ежедневная сводка трафика. Команды в чате (только
            для указанных chat_id): /status, /users, /new &lt;имя&gt; [лимит ГиБ], /sub &lt;id|имя&gt;, /restart.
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
        <div className="text-sm">
          Статус: <span className="font-medium">{cfg?.enabled ? "включён" : "выключен"}</span>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="tg-token">Токен бота (@BotFather)</Label>
            <Input id="tg-token" type="password" placeholder="123456:ABC-DEF…" value={token} onChange={(e) => setToken(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="tg-chats">chat_id администраторов</Label>
            <Input id="tg-chats" placeholder="123456789, -1001234567890" value={chats} onChange={(e) => setChats(e.target.value)} />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="button" onClick={() => save(true)} disabled={busy}>
            {busy ? "Сохранение…" : "Сохранить и включить"}
          </Button>
          <Button type="button" variant="outline" onClick={() => save(false)} disabled={busy}>
            Отключить
          </Button>
          <Button type="button" variant="ghost" onClick={test} disabled={busy}>
            Отправить тест
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
