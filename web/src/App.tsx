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
      <div className="flex min-h-screen items-center justify-center text-sm text-muted-foreground">Загрузка…</div>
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
    <div className="flex min-h-screen items-center justify-center bg-secondary/40 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="text-center">
          <CardTitle className="text-xl">NoriPanel</CardTitle>
          <CardDescription className="text-base font-medium text-foreground">{title}</CardDescription>
          <CardDescription>{description}</CardDescription>
        </CardHeader>
        <CardContent>{content}</CardContent>
      </Card>
    </div>
  );
}
