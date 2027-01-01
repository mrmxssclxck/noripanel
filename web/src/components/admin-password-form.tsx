import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z
  .object({
    current: z.string().min(1, "Введите текущий пароль"),
    password: z.string().min(8, "Минимум 8 символов"),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, { path: ["confirm"], message: "Пароли не совпадают" })
  .refine((v) => v.password !== v.current, {
    path: ["password"],
    message: "Новый пароль должен отличаться от текущего",
  });

type Values = z.infer<typeof schema>;

type Props = {
  onRequireTwoFactor: (token: string) => void;
};

export function AdminPasswordForm({ onRequireTwoFactor }: Props) {
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { current: "", password: "", confirm: "" },
  });

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setNotice("");
    setSubmitting(true);
    try {
      const res = await api.changePassword(undefined, values.current, values.password);
      form.reset();
      if (res.next === "2fa") {
        onRequireTwoFactor(res.token);
        return;
      }
      setNotice("Пароль изменён. Остальные сессии администратора завершены.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  return (
    <form onSubmit={onSubmit} className="space-y-4" noValidate>
      {notice && (
        <Alert>
          <AlertDescription className="text-foreground">{notice}</AlertDescription>
        </Alert>
      )}
      {error && (
        <Alert variant="destructive">
          <AlertDescription className="text-destructive">{error}</AlertDescription>
        </Alert>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2 sm:col-span-2">
          <Label htmlFor="admin-current-password">Текущий пароль</Label>
          <Input
            id="admin-current-password"
            type="password"
            autoComplete="current-password"
            {...form.register("current")}
          />
          {form.formState.errors.current && (
            <p className="text-sm text-destructive">{form.formState.errors.current.message}</p>
          )}
        </div>
        <div className="space-y-2">
          <Label htmlFor="admin-new-password">Новый пароль</Label>
          <Input
            id="admin-new-password"
            type="password"
            autoComplete="new-password"
            {...form.register("password")}
          />
          {form.formState.errors.password && (
            <p className="text-sm text-destructive">{form.formState.errors.password.message}</p>
          )}
        </div>
        <div className="space-y-2">
          <Label htmlFor="admin-confirm-password">Повторите новый пароль</Label>
          <Input
            id="admin-confirm-password"
            type="password"
            autoComplete="new-password"
            {...form.register("confirm")}
          />
          {form.formState.errors.confirm && (
            <p className="text-sm text-destructive">{form.formState.errors.confirm.message}</p>
          )}
        </div>
      </div>
      <Button type="submit" disabled={submitting}>
        {submitting ? "Сохранение…" : "Сменить пароль"}
      </Button>
    </form>
  );
}
