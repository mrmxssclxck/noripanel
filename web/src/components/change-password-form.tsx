import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type NextResponse } from "@/lib/api";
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
  token: string;
  onResult: (res: NextResponse) => void;
};

export function ChangePasswordForm({ token, onResult }: Props) {
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { current: "", password: "", confirm: "" },
  });

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      onResult(await api.changePassword(token, values.current, values.password));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  return (
    <form onSubmit={onSubmit} className="space-y-4" noValidate>
      <p className="text-sm text-muted-foreground">При первом входе или после сброса пароля его нужно сменить.</p>
      <div className="space-y-2">
        <Label htmlFor="current">Текущий пароль</Label>
        <Input id="current" type="password" autoComplete="current-password" {...form.register("current")} />
        {form.formState.errors.current && (
          <p className="text-sm text-destructive">{form.formState.errors.current.message}</p>
        )}
      </div>
      <div className="space-y-2">
        <Label htmlFor="new-password">Новый пароль</Label>
        <Input id="new-password" type="password" autoComplete="new-password" {...form.register("password")} />
        {form.formState.errors.password && (
          <p className="text-sm text-destructive">{form.formState.errors.password.message}</p>
        )}
      </div>
      <div className="space-y-2">
        <Label htmlFor="confirm">Повторите новый пароль</Label>
        <Input id="confirm" type="password" autoComplete="new-password" {...form.register("confirm")} />
        {form.formState.errors.confirm && (
          <p className="text-sm text-destructive">{form.formState.errors.confirm.message}</p>
        )}
      </div>
      {error && (
        <Alert variant="destructive">
          <AlertDescription className="text-destructive">{error}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" className="w-full" disabled={submitting}>
        {submitting ? "Сохранение…" : "Сменить пароль"}
      </Button>
    </form>
  );
}
