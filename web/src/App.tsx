import { useEffect, useState, type ReactNode } from "react";

import { api, type NextResponse, type User } from "@/lib/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { LoginForm } from "@/components/login-form";
import { TwoFactorForm } from "@/components/two-factor-form";
import { ChangePasswordForm } from "@/components/change-password-form";
import { Dashboard } from "@/components/dashboard";

type Phase =
  | { kind: "loading" }
  | { kind: "login" }
  | { kind: "2fa"; token: string }
  | { kind: "change"; token: string }
  | { kind: "ready"; user: User };

export default function App() {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });

  useEffect(() => {
    api
      .me()
      .then(({ user }) => setPhase({ kind: "ready", user }))
      .catch(() => setPhase({ kind: "login" }));
  }, []);

  const applyNext = (res: NextResponse) => {
    if (res.next === "done") setPhase({ kind: "ready", user: res.user });
    else if (res.next === "2fa") setPhase({ kind: "2fa", token: res.token });
    else setPhase({ kind: "change", token: res.token });
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      // The cookie is cleared server-side; a failed request still returns to the login screen.
    }
    setPhase({ kind: "login" });
  };

  if (phase.kind === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center gap-3 text-sm text-muted-foreground">
        <span className="size-2 animate-pulse rounded-full bg-primary shadow-[0_0_12px_var(--primary)]" />
        Загрузка…
      </div>
    );
  }

  if (phase.kind === "ready") {
    return (
      <Dashboard
        user={phase.user}
        onUserChange={(user) => setPhase({ kind: "ready", user })}
        onLogout={logout}
      />
    );
  }

  let title = "Вход в панель";
  let description = "Введите учётные данные администратора.";
  let content: ReactNode;

  if (phase.kind === "login") {
    content = <LoginForm onResult={applyNext} />;
  } else if (phase.kind === "2fa") {
    title = "Двухфакторная аутентификация";
    description = "Подтвердите вход вторым фактором.";
    content = <TwoFactorForm token={phase.token} onResult={applyNext} onBack={() => setPhase({ kind: "login" })} />;
  } else {
    title = "Смена пароля";
    description = "Задайте новый пароль администратора.";
    content = <ChangePasswordForm token={phase.token} onResult={applyNext} />;
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="page-enter w-full max-w-md space-y-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <div className="flex size-12 items-center justify-center rounded-2xl bg-gradient-to-br from-primary via-primary to-[oklch(0.7_0.16_220)] text-lg font-bold text-primary-foreground shadow-[0_16px_40px_-16px_var(--primary)]">
            N
          </div>
          <div>
            <div className="text-xl font-semibold tracking-tight">NoriPanel</div>
            <div className="text-[11px] uppercase tracking-[0.22em] text-muted-foreground">Proxy control</div>
          </div>
        </div>
        <Card className="w-full border-white/10 bg-card/65 backdrop-blur-2xl">
          <CardHeader className="text-center">
            <CardTitle className="text-xl">{title}</CardTitle>
            <CardDescription>{description}</CardDescription>
          </CardHeader>
          <CardContent>{content}</CardContent>
        </Card>
      </div>
    </div>
  );
}
