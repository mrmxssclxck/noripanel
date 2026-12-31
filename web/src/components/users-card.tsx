import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";

import {
  api,
  errorMessage,
  type ClientUser,
  type ClientUserInput,
  type ClientUserUpdate,
  type Group,
  type UserLinksView,
} from "@/lib/api";
import { formatBytes, formatDate, PROTOCOL_LABELS } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoHint } from "@/components/ui/info-hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Alert, AlertDescription } from "@/components/ui/alert";

const schema = z.object({
  name: z.string().trim().min(1, "Введите имя"),
  limit_gb: z.number({ error: "Введите число" }).min(0, "Не меньше 0"),
  expire_days: z.number({ error: "Введите число" }).int("Целое число").min(0, "Не меньше 0").max(3650, "Не больше 3650"),
  device_limit: z.number({ error: "Введите число" }).int("Целое число").min(0, "Не меньше 0"),
  reset_monthly: z.boolean(),
});

type Values = z.infer<typeof schema>;

const defaults: Values = { name: "", limit_gb: 0, expire_days: 0, device_limit: 0, reset_monthly: false };

const editSchema = z.object({
  name: z.string().trim().min(1, "Введите имя"),
  limit_gb: z.number({ error: "Введите число" }).min(0, "Не меньше 0"),
  expire_date: z
    .string()
    .trim()
    .refine((v) => v === "" || /^\d{4}-\d{2}-\d{2}$/.test(v), "Укажите дату в формате ГГГГ-ММ-ДД"),
  device_limit: z.number({ error: "Введите число" }).int("Целое число").min(0, "Не меньше 0"),
  reset_monthly: z.boolean(),
  enabled: z.boolean(),
  group_id: z.string(),
});

type EditValues = z.infer<typeof editSchema>;

function toDateInput(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function bytesToGb(bytes: number): number {
  if (bytes <= 0) return 0;
  return Math.round((bytes / 1024 ** 3) * 100) / 100;
}

function statusLabel(u: ClientUser): string {
  if (!u.enabled) return "выключен";
  if (!u.active) return "неактивен (лимит или срок)";
  return "активен";
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function triggerDownload(url: string) {
  const a = document.createElement("a");
  a.href = url;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

type Props = {
  tick: number;
  onChanged: () => void;
};

export function UsersCard({ tick, onChanged }: Props) {
  const [list, setList] = useState<ClientUser[]>([]);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [links, setLinks] = useState<UserLinksView | null>(null);
  const [linksError, setLinksError] = useState("");
  const [subAddress, setSubAddress] = useState("");
  const [subCountry, setSubCountry] = useState("");
  const [subFlag, setSubFlag] = useState("");
  const [subBusy, setSubBusy] = useState(false);
  const [subNotice, setSubNotice] = useState("");
  const [copied, setCopied] = useState("");
  const [zoomedQr, setZoomedQr] = useState<{ src: string; alt: string } | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [groupChoice, setGroupChoice] = useState("none");
  const [newGroup, setNewGroup] = useState("");
  const [editing, setEditing] = useState<ClientUser | null>(null);
  const [editSubmitting, setEditSubmitting] = useState(false);
  const [menuId, setMenuId] = useState<number | null>(null);

  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: defaults });
  const editForm = useForm<EditValues>({
    resolver: zodResolver(editSchema),
    defaultValues: {
      name: "",
      limit_gb: 0,
      expire_date: "",
      device_limit: 0,
      reset_monthly: false,
      enabled: true,
      group_id: "none",
    },
  });
  const editGroup = editForm.watch("group_id");

  useEffect(() => {
    if (!zoomedQr) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setZoomedQr(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [zoomedQr]);

  useEffect(() => {
    api
      .users()
      .then(({ users }) => {
        setList(users);
        setError("");
      })
      .catch((err) => setError(errorMessage(err)));
    api
      .subscriptionSettings()
      .then((s) => {
        setSubAddress(s.server_address);
        setSubCountry(s.country_code || "");
        setSubFlag(s.country_flag || "");
      })
      .catch(() => {});
    api
      .groups()
      .then(({ groups: gs }) => setGroups(gs ?? []))
      .catch(() => {});
  }, [tick]);

  const addGroup = async () => {
    setError("");
    if (!newGroup.trim()) return;
    try {
      await api.createGroup(newGroup.trim());
      setNewGroup("");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const removeGroup = async (g: Group) => {
    if (!window.confirm(`Удалить группу «${g.name}»? Пользователи останутся без группы.`)) return;
    setError("");
    try {
      await api.deleteGroup(g.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const groupName = (id: number | null) => (id ? groups.find((g) => g.id === id)?.name ?? `#${id}` : "—");

  const onSubmit = form.handleSubmit(async (values) => {
    setError("");
    setSubmitting(true);
    try {
      const payload: ClientUserInput = {
        name: values.name,
        traffic_limit: Math.round(values.limit_gb * 1024 ** 3),
        device_limit: values.device_limit,
        reset_monthly: values.reset_monthly,
      };
      if (values.expire_days > 0) {
        payload.expire_at = new Date(Date.now() + values.expire_days * 86400 * 1000).toISOString();
      }
      if (groupChoice !== "none") payload.group_id = Number(groupChoice);
      await api.createUser(payload);
      form.reset(defaults);
      setGroupChoice("none");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  });

  const startEdit = (u: ClientUser) => {
    setError("");
    setEditing(u);
    editForm.reset({
      name: u.name,
      limit_gb: bytesToGb(u.traffic_limit),
      expire_date: toDateInput(u.expire_at),
      device_limit: u.device_limit,
      reset_monthly: u.reset_monthly,
      enabled: u.enabled,
      group_id: u.group_id ? String(u.group_id) : "none",
    });
  };

  const saveEdit = editForm.handleSubmit(async (values) => {
    if (!editing) return;
    setError("");
    setEditSubmitting(true);
    try {
      const payload: ClientUserUpdate = {
        name: values.name,
        enabled: values.enabled,
        traffic_limit: Math.round(values.limit_gb * 1024 ** 3),
        device_limit: values.device_limit,
        reset_monthly: values.reset_monthly,
      };
      if (values.expire_date) {
        const d = new Date(`${values.expire_date}T23:59:59`);
        if (Number.isNaN(d.getTime())) {
          setError("Некорректная дата окончания");
          return;
        }
        payload.expire_at = d.toISOString();
      } else {
        payload.remove_expiry = true;
      }
      if (values.group_id === "none") payload.remove_group = true;
      else payload.group_id = Number(values.group_id);
      await api.updateUser(editing.id, payload);
      if (links?.user_id === editing.id) {
        api.userLinks(editing.id).then(setLinks).catch(() => {});
      }
      setEditing(null);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setEditSubmitting(false);
    }
  });

  const toggle = async (u: ClientUser) => {
    setError("");
    try {
      await api.updateUser(u.id, { enabled: !u.enabled });
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const resetTraffic = async (u: ClientUser) => {
    setError("");
    try {
      await api.resetUserTraffic(u.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const remove = async (u: ClientUser) => {
    if (!window.confirm(`Удалить пользователя «${u.name}»?`)) return;
    setError("");
    try {
      await api.deleteUser(u.id);
      if (links?.user_id === u.id) setLinks(null);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const openLinks = async (u: ClientUser) => {
    setLinksError("");
    try {
      setLinks(await api.userLinks(u.id));
    } catch (err) {
      setLinksError(errorMessage(err));
    }
  };

  const saveCountryFlag = async () => {
    setSubBusy(true);
    setSubNotice("");
    setError("");
    try {
      const res = await api.saveSubscriptionSettings(subAddress.trim(), subCountry.trim().toLowerCase());
      setSubCountry(res.country_code || "");
      setSubFlag(res.country_flag || "");
      setSubNotice(
        res.country_code
          ? `Флаг сохранён: ${res.country_flag} — узлы в подписке будут вида «${res.country_flag} Имя узла».`
          : "Код страны очищен — флаг будет определён автоматически по IP сервера.",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubBusy(false);
    }
  };

  const saveSubAddress = async () => {
    setSubBusy(true);
    setSubNotice("");
    setError("");
    try {
      const res = await api.saveSubscriptionSettings(subAddress.trim());
      setSubAddress(res.server_address);
      setSubNotice(
        res.server_address
          ? "Адрес сервера сохранён: он используется в ссылках для REALITY и Shadowsocks."
          : "Адрес сервера очищен: для REALITY/SS будет использоваться домен панели из запроса.",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubBusy(false);
    }
  };

  const doCopy = async (text: string, key: string) => {
    if (await copyText(text)) {
      setCopied(key);
      window.setTimeout(() => setCopied(""), 1500);
    }
  };

  return (
    <>
      <Card className="md:col-span-2">
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            Пользователи
            <InfoHint title="Пользователи">
              Лимит трафика и срок действия проверяются каждые 30 секунд; превысивший лимит отключается без перезапуска
              Xray. Единая подписка <code>/sub/&lt;token&gt;</code> отдаёт конфиг под sing-box, v2rayN/URI и Mihomo/Clash.
            </InfoHint>
          </CardTitle>
        </CardHeader>
      <CardContent className="space-y-6">
        {error && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{error}</AlertDescription>
          </Alert>
        )}
        {linksError && (
          <Alert variant="destructive">
            <AlertDescription className="text-destructive">{linksError}</AlertDescription>
          </Alert>
        )}

        {editing && (
          <form onSubmit={saveEdit} className="space-y-4 rounded-lg border border-primary/30 bg-primary/[0.04] p-4" noValidate>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <div className="text-sm font-medium">Редактирование пользователя «{editing.name}»</div>
                <div className="text-xs text-muted-foreground">
                  Использовано трафика: {formatBytes(editing.traffic_used)}. Лимит 0 — без ограничения.
                </div>
              </div>
              <Button type="button" size="sm" variant="ghost" onClick={() => setEditing(null)}>
                Отмена
              </Button>
            </div>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <div className="space-y-2">
                <Label htmlFor="edit-user-name">Имя</Label>
                <Input id="edit-user-name" {...editForm.register("name")} />
                {editForm.formState.errors.name && (
                  <p className="text-sm text-destructive">{editForm.formState.errors.name.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="edit-user-limit">Лимит трафика, ГиБ (0 — без лимита)</Label>
                <Input
                  id="edit-user-limit"
                  type="number"
                  min={0}
                  step="0.01"
                  {...editForm.register("limit_gb", { valueAsNumber: true })}
                />
                {editForm.formState.errors.limit_gb && (
                  <p className="text-sm text-destructive">{editForm.formState.errors.limit_gb.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="edit-user-expire">Действует до (пусто — бессрочно)</Label>
                <Input id="edit-user-expire" type="date" {...editForm.register("expire_date")} />
                {editForm.formState.errors.expire_date && (
                  <p className="text-sm text-destructive">{editForm.formState.errors.expire_date.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="edit-user-devices">Устройств/IP (0 — без лимита)</Label>
                <Input
                  id="edit-user-devices"
                  type="number"
                  min={0}
                  {...editForm.register("device_limit", { valueAsNumber: true })}
                />
                {editForm.formState.errors.device_limit && (
                  <p className="text-sm text-destructive">{editForm.formState.errors.device_limit.message}</p>
                )}
              </div>
              <div className="space-y-2">
                <Label>Группа</Label>
                <Select
                  value={editGroup}
                  onValueChange={(v) => editForm.setValue("group_id", v, { shouldValidate: true })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">— без группы —</SelectItem>
                    {groups.map((g) => (
                      <SelectItem key={g.id} value={String(g.id)}>
                        {g.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col justify-end gap-2 pb-1 text-sm">
                <label className="flex items-center gap-2">
                  <input type="checkbox" {...editForm.register("enabled")} />
                  Пользователь включён
                </label>
                <label className="flex items-center gap-2">
                  <input type="checkbox" {...editForm.register("reset_monthly")} />
                  Сбрасывать трафик каждый месяц
                </label>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={editSubmitting}>
                {editSubmitting ? "Сохранение…" : "Сохранить изменения"}
              </Button>
              <Button type="button" variant="outline" onClick={() => setEditing(null)} disabled={editSubmitting}>
                Отмена
              </Button>
            </div>
          </form>
        )}

        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">Пользователей пока нет.</p>
        ) : (
          <>
            <div className="space-y-3 xl:hidden">
              {list.map((u) => (
                <div key={u.id} className="rounded-lg border p-3 text-sm">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 font-medium break-words">{u.name}</div>
                    <span
                      className={
                        "shrink-0 text-xs " + (u.active ? "text-foreground" : "text-muted-foreground")
                      }
                    >
                      {statusLabel(u)}
                    </span>
                  </div>
                  <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
                    <div className="min-w-0">
                      <dt className="text-muted-foreground">Трафик</dt>
                      <dd className="break-words">
                        {formatBytes(u.traffic_used)}
                        {u.traffic_limit > 0 ? ` / ${formatBytes(u.traffic_limit)}` : " / без лимита"}
                        {u.reset_monthly && <span className="block text-muted-foreground">сброс ежемесячно</span>}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-muted-foreground">Устройств</dt>
                      <dd>{u.device_limit > 0 ? u.device_limit : "без лимита"}</dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-muted-foreground">Группа</dt>
                      <dd className="break-words">{groupName(u.group_id)}</dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-muted-foreground">Действует до</dt>
                      <dd>{u.expire_at ? formatDate(u.expire_at) : "бессрочно"}</dd>
                    </div>
                  </dl>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <Button size="sm" variant="outline" onClick={() => startEdit(u)}>
                      Изменить
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => openLinks(u)}>
                      Ссылки
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => toggle(u)}>
                      {u.enabled ? "Выключить" : "Включить"}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => resetTraffic(u)}>
                      Сбросить трафик
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => remove(u)}>
                      Удалить
                    </Button>
                  </div>
                </div>
              ))}
            </div>
            <div className="hidden w-full max-w-full xl:block">
              <div className="rounded-[20px] border border-edge">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-edge bg-glass text-left text-[11px] tracking-wider text-muted-foreground uppercase">
                      <th className="py-2.5 pr-3 pl-4 font-medium">Имя</th>
                      <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Статус</th>
                      <th className="py-2.5 pr-3 font-medium">Трафик</th>
                      <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Устройств</th>
                      <th className="py-2.5 pr-3 font-medium">Группа</th>
                      <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Действует до</th>
                      <th className="py-2.5 pr-4 text-right font-medium">Действия</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((u) => (
                      <tr
                        key={u.id}
                        className="border-b border-edge transition-colors last:border-0 hover:bg-glass"
                      >
                        <td className="max-w-[180px] py-3 pr-3 pl-4 align-middle font-medium break-words">
                          {u.name}
                        </td>
                        <td className="py-3 pr-3 align-middle whitespace-nowrap">
                          <span
                            className={
                              "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium " +
                              (u.active
                                ? "border-primary/25 bg-primary/10 text-primary"
                                : "border-edge bg-glass text-muted-foreground")
                            }
                          >
                            <span
                              className={
                                "size-1.5 rounded-full " + (u.active ? "bg-primary" : "bg-muted-foreground/60")
                              }
                            />
                            {statusLabel(u)}
                          </span>
                        </td>
                        <td className="py-3 pr-3 align-middle whitespace-nowrap tabular-nums">
                          <div>
                            {formatBytes(u.traffic_used)}
                            {u.traffic_limit > 0 ? ` / ${formatBytes(u.traffic_limit)}` : " / без лимита"}
                          </div>
                          {u.reset_monthly && <div className="text-xs text-muted-foreground">сброс ежемесячно</div>}
                        </td>
                        <td className="py-3 pr-3 align-middle whitespace-nowrap tabular-nums">
                          {u.device_limit > 0 ? u.device_limit : "без лимита"}
                        </td>
                        <td className="py-3 pr-3 align-middle whitespace-nowrap">{groupName(u.group_id)}</td>
                        <td className="py-3 pr-3 align-middle whitespace-nowrap tabular-nums">
                          {u.expire_at ? formatDate(u.expire_at) : "бессрочно"}
                        </td>
                        <td className="py-3 pr-4 align-middle">
                          <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
                            <Button size="sm" variant="outline" onClick={() => startEdit(u)}>
                              Изменить
                            </Button>
                            <Button size="sm" variant="outline" onClick={() => openLinks(u)}>
                              Ссылки
                            </Button>
                            <div className="relative">
                              <Button
                                size="sm"
                                variant="ghost"
                                className="px-2.5"
                                aria-label="Другие действия"
                                aria-haspopup="menu"
                                aria-expanded={menuId === u.id}
                                onClick={() => setMenuId(menuId === u.id ? null : u.id)}
                              >
                                <span className="text-base leading-none tracking-widest">···</span>
                              </Button>
                              {menuId === u.id && (
                                <>
                                  <button
                                    type="button"
                                    aria-label="Закрыть меню"
                                    className="fixed inset-0 z-20 cursor-default"
                                    onClick={() => setMenuId(null)}
                                  />
                                  <div
                                    role="menu"
                                    className="absolute top-full right-0 z-30 mt-1 w-44 rounded-[20px] border border-edge bg-popover p-1.5 text-left shadow-[0_24px_50px_-16px_rgba(0,0,0,0.5)]"
                                  >
                                    <button
                                      type="button"
                                      role="menuitem"
                                      className="flex w-full items-center rounded-[14px] px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-glass-2 hover:text-foreground"
                                      onClick={() => {
                                        setMenuId(null);
                                        resetTraffic(u);
                                      }}
                                    >
                                      Сбросить трафик
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      className="flex w-full items-center rounded-[14px] px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-glass-2 hover:text-foreground"
                                      onClick={() => {
                                        setMenuId(null);
                                        toggle(u);
                                      }}
                                    >
                                      {u.enabled ? "Выключить" : "Включить"}
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      className="flex w-full items-center rounded-[14px] px-3 py-2 text-sm text-destructive transition-colors hover:bg-destructive/15"
                                      onClick={() => {
                                        setMenuId(null);
                                        remove(u);
                                      }}
                                    >
                                      Удалить
                                    </button>
                                  </div>
                                </>
                              )}
                            </div>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {links && (
          <div className="space-y-4 rounded-lg border p-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-sm font-medium">Ссылки пользователя «{links.user_name}»</div>
                <div className="text-xs text-muted-foreground">
                  {links.active ? "Подписка активна" : "Подписка неактивна (выключен, истёк срок или превышен лимит)"}
                </div>
              </div>
              <Button size="sm" variant="ghost" onClick={() => setLinks(null)}>
                Закрыть
              </Button>
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Label>Ссылка подписки</Label>
                <InfoHint title="Подписка">
                  Отсканируйте QR в приложении (v2rayNG, Hiddify, NekoBox, Mihomo и т.д.) — подписка подключит все
                  включённые протоколы в формате, который поддерживает клиент. Нажмите на QR-код, чтобы увеличить его.
                  Формат можно задать явно: <code>?format=sing-box</code>, <code>?format=clash</code> или{" "}
                  <code>?format=v2ray</code>.
                </InfoHint>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                {links.subscription_qr && (
                  <button
                    type="button"
                    title="Нажмите, чтобы увеличить QR-код"
                    aria-label="Увеличить QR-код ссылки подписки"
                    onClick={() => setZoomedQr({ src: links.subscription_qr ?? "", alt: "QR-код ссылки подписки" })}
                    className="shrink-0 cursor-zoom-in rounded-xl border border-edge bg-white p-1.5 shadow-sm transition-transform duration-200 hover:scale-[1.04] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-primary/20"
                  >
                    <img src={links.subscription_qr} alt="QR-код ссылки подписки" className="block size-36 rounded-lg" />
                  </button>
                )}
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="min-w-0 flex-1 rounded-md bg-secondary p-2 text-xs break-all">{links.subscription_url}</code>
                    <Button size="sm" variant="outline" onClick={() => doCopy(links.subscription_url, "sub")}>
                      {copied === "sub" ? "Скопировано" : "Копировать"}
                    </Button>
                  </div>
                </div>
              </div>
            </div>

            {links.links.length === 0 ? (
              <p className="text-sm text-muted-foreground">Включённых инбаундов нет — ссылок пока нет.</p>
            ) : (
              <div className="grid gap-4 sm:grid-cols-2">
                {links.links.map((l) => (
                  <div key={l.node_id} className="flex min-w-0 flex-col gap-3 rounded-lg border p-3 sm:flex-row">
                    <button
                      type="button"
                      title="Нажмите, чтобы увеличить QR-код"
                      aria-label={`Увеличить QR-код для ${l.name}`}
                      onClick={() => setZoomedQr({ src: l.qr, alt: `QR для ${l.name}` })}
                      className="h-fit shrink-0 cursor-zoom-in self-center rounded-xl border border-edge bg-white p-1.5 shadow-sm transition-transform duration-200 hover:scale-[1.04] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-primary/20 sm:self-start"
                    >
                      <img src={l.qr} alt={`QR для ${l.name}`} className="block size-36 rounded-lg sm:size-32" />
                    </button>
                    <div className="min-w-0 flex-1 space-y-1 text-sm">
                      <div className="font-medium break-all">{l.name}</div>
                      <div className="text-xs text-muted-foreground">
                        {PROTOCOL_LABELS[l.protocol] ?? l.protocol} · {l.host}:{l.port}
                      </div>
                      <code className="block max-h-40 overflow-y-auto rounded-md bg-secondary p-1.5 text-[11px] break-all whitespace-pre-wrap">
                        {l.uri}
                      </code>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" variant="outline" onClick={() => doCopy(l.uri, `uri-${l.node_id}`)}>
                          {copied === `uri-${l.node_id}` ? "Скопировано" : "Копировать"}
                        </Button>
                        {(l.protocol.startsWith("amneziawg") || l.protocol === "masque") && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => triggerDownload(api.userConfigUrl(links.user_id, l.node_id))}
                          >
                            Скачать .{l.protocol === "masque" ? "json" : "conf"}
                          </Button>
                        )}
                        {l.mihomo && (
                          <>
                            <Button size="sm" variant="outline" onClick={() => doCopy(l.mihomo ?? "", `mihomo-${l.node_id}`)}>
                              {copied === `mihomo-${l.node_id}` ? "Скопировано" : "Копировать Mihomo"}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => triggerDownload(api.userConfigUrl(links.user_id, l.node_id, "mihomo"))}
                            >
                              Скачать .yaml
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="space-y-3 rounded-lg border p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            Адрес сервера для подписок
            <InfoHint title="Адрес сервера для подписок">
              Публичный домен или IP этого VPS (без порта и схемы) — подставляется в ссылки REALITY и Shadowsocks. Для
              инбаундов с доменом (WS/XHTTP+TLS) используется их домен.
            </InfoHint>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-72">
              <Label htmlFor="sub-address">Домен или IP</Label>
              <Input
                id="sub-address"
                placeholder="vpn.example.com или 203.0.113.5"
                value={subAddress}
                onChange={(e) => setSubAddress(e.target.value)}
              />
            </div>
            <Button type="button" onClick={saveSubAddress} disabled={subBusy}>
              {subBusy ? "Сохранение…" : "Сохранить адрес"}
            </Button>
          </div>
          {subNotice && (
            <Alert>
              <AlertDescription className="text-foreground">{subNotice}</AlertDescription>
            </Alert>
          )}
        </div>

        <div className="space-y-3 rounded-lg border p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            <span>Флаг страны в подписке</span>
            {subFlag && <span className="text-base leading-none">{subFlag}</span>}
            <InfoHint title="Флаг страны">
              Emoji-флаг добавляется к названиям узлов в Happ, Hiddify, Clash и других клиентах. Укажите код страны
              (две латинские буквы, например <code>fi</code> — Финляндия, <code>ru</code> — Россия,{" "}
              <code>de</code> — Германия). Оставьте пустым, чтобы определять страну автоматически по IP сервера.
            </InfoHint>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-40">
              <Label htmlFor="sub-country">Код страны</Label>
              <Input
                id="sub-country"
                placeholder="авто"
                maxLength={2}
                value={subCountry}
                onChange={(e) => setSubCountry(e.target.value.replace(/[^a-zA-Z]/g, "").toLowerCase())}
              />
            </div>
            <Button type="button" variant="outline" onClick={saveCountryFlag} disabled={subBusy}>
              {subBusy ? "Сохранение…" : "Сохранить флаг"}
            </Button>
          </div>
        </div>

        <div className="space-y-3 rounded-lg border p-4">
          <div className="text-sm font-medium">Группы пользователей</div>
          <div className="flex flex-wrap gap-2">
            {groups.length === 0 && <span className="text-sm text-muted-foreground">Групп пока нет.</span>}
            {groups.map((g) => (
              <span key={g.id} className="inline-flex items-center gap-2 rounded-md border px-2 py-1 text-sm">
                {g.name} <span className="text-xs text-muted-foreground">({g.users})</span>
                <button type="button" className="text-xs text-muted-foreground hover:text-destructive" onClick={() => removeGroup(g)}>
                  ×
                </button>
              </span>
            ))}
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-full space-y-2 sm:w-64">
              <Label htmlFor="new-group">Новая группа</Label>
              <Input id="new-group" placeholder="Например, Семья" value={newGroup} onChange={(e) => setNewGroup(e.target.value)} />
            </div>
            <Button type="button" variant="outline" onClick={addGroup} disabled={!newGroup.trim()}>
              Создать группу
            </Button>
          </div>
        </div>

        <form onSubmit={onSubmit} className="space-y-4 rounded-lg border p-4" noValidate>
          <div className="text-sm font-medium">Новый пользователь</div>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <div className="space-y-2">
              <Label htmlFor="user-name">Имя</Label>
              <Input id="user-name" placeholder="Например, Иван" {...form.register("name")} />
              {form.formState.errors.name && (
                <p className="text-sm text-destructive">{form.formState.errors.name.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="user-limit">Лимит трафика, ГиБ (0 — без лимита)</Label>
              <Input id="user-limit" type="number" min={0} step="0.01" {...form.register("limit_gb", { valueAsNumber: true })} />
              {form.formState.errors.limit_gb && (
                <p className="text-sm text-destructive">{form.formState.errors.limit_gb.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="user-days">Срок, дней (0 — бессрочно)</Label>
              <Input id="user-days" type="number" min={0} max={3650} {...form.register("expire_days", { valueAsNumber: true })} />
              {form.formState.errors.expire_days && (
                <p className="text-sm text-destructive">{form.formState.errors.expire_days.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="user-devices">Устройств/IP (0 — без лимита)</Label>
              <Input id="user-devices" type="number" min={0} {...form.register("device_limit", { valueAsNumber: true })} />
              {form.formState.errors.device_limit && (
                <p className="text-sm text-destructive">{form.formState.errors.device_limit.message}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label>Группа</Label>
              <Select value={groupChoice} onValueChange={setGroupChoice}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">— без группы —</SelectItem>
                  {groups.map((g) => (
                    <SelectItem key={g.id} value={String(g.id)}>
                      {g.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" {...form.register("reset_monthly")} />
            Сбрасывать трафик каждый месяц
          </label>
          <Button type="submit" disabled={submitting}>
            {submitting ? "Создание…" : "Создать пользователя"}
          </Button>
        </form>
        </CardContent>
      </Card>

      {zoomedQr && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/80 p-3 backdrop-blur-sm sm:p-4"
          role="dialog"
          aria-modal="true"
          aria-label={zoomedQr.alt}
          onClick={() => setZoomedQr(null)}
        >
          <div
            className="flex max-h-[95dvh] w-full max-w-[min(94vw,760px)] flex-col items-center gap-3 overflow-y-auto rounded-2xl border border-edge bg-popover/95 p-3 shadow-2xl backdrop-blur-2xl sm:p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <img
              src={zoomedQr.src}
              alt={zoomedQr.alt}
              className="h-auto max-h-[70dvh] w-auto max-w-full rounded-xl bg-white [image-rendering:pixelated] sm:max-h-[76dvh]"
            />
            <div className="flex flex-wrap items-center justify-center gap-2">
              <span className="max-w-[min(85vw,460px)] text-center text-xs text-muted-foreground">
                Для AmneziaWG / AmneziaVPN сканируйте QR узла AmneziaWG. Нажмите вне окна или Esc, чтобы закрыть
              </span>
              <Button size="sm" variant="outline" onClick={() => setZoomedQr(null)}>
                Закрыть
              </Button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
