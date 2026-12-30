import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import { api, errorMessage, type NextResponse } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z.object({
  code: z.string().trim().min(6, "Введите код из приложения или резервный код"),
});

type Values = z.infer<typeof schema>;

type Props = {
  token: string;
  onResult: (res: NextResponse) => void;
  onBack: () => void;
};

export function TwoFactorForm({ token, onResult, onBack }: Props) {
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { code: "" },
  });

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      onResult(await api.twoFactor(token, values.code));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  return (
    <form onSubmit={onSubmit} className="space-y-4" noValidate>
      <p className="text-sm text-muted-foreground">
        Введите 6-значный код из приложения-аутентификатора или один из резервных кодов.
      </p>
      <div className="space-y-2">
        <Label htmlFor="code">Код подтверждения</Label>
        <Input id="code" autoComplete="one-time-code" autoFocus {...form.register("code")} />
        {form.formState.errors.code && (
          <p className="text-sm text-destructive">{form.formState.errors.code.message}</p>
        )}
      </div>
      {error && (
        <Alert variant="destructive">
          <AlertDescription className="text-destructive">{error}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" className="w-full" disabled={submitting}>
        {submitting ? "Проверка…" : "Подтвердить"}
      </Button>
      <Button type="button" variant="ghost" className="w-full" onClick={onBack}>
        Назад ко входу
      </Button>
    </form>
  );
}
