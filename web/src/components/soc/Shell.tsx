import { Link, useRouterState, useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Bell,
  Moon,
  Sun,
  LayoutDashboard,
  Network,
  ShieldAlert,
  Crosshair,
  Wrench,
  Radio,
  Menu,
  X,
  FlaskConical,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ROLES, useRole, type Role } from "@/lib/rbac";
import { useTheme } from "@/lib/theme";
import * as api from "@/lib/api";

type NavItem = { to: string; label: string; hint: string; icon: LucideIcon };
type NavGroup = { id: "live" | "simulate" | "fix"; label: string; items: NavItem[] };

/** Navigation follows the workflow: watch live, simulate, then fix. */
export const NAV_GROUPS: NavGroup[] = [
  {
    id: "live",
    label: "Live",
    items: [
      { to: "/", label: "Overview", hint: "Live posture and latest simulation", icon: LayoutDashboard },
      { to: "/telemetry", label: "Endpoints", hint: "Agents, detections, response", icon: Radio },
    ],
  },
  {
    id: "simulate",
    label: "Simulate",
    items: [
      { to: "/topology", label: "Digital twin", hint: "Modeled network and CVEs", icon: Network },
      { to: "/simulation", label: "Attack replay", hint: "Run and replay the world model", icon: Crosshair },
      { to: "/exposure", label: "Exposure", hint: "Attack paths and chokepoints", icon: ShieldAlert },
    ],
  },
  {
    id: "fix",
    label: "Fix",
    items: [
      { to: "/patches", label: "Patch priorities", hint: "Simulation rank vs CVSS rank", icon: Wrench },
      { to: "/benchmark", label: "Benchmark", hint: "Does it beat CVSS?", icon: FlaskConical },
    ],
  },
];

function DefendNetMark() {
  return (
    <span className="flex items-center gap-2.5">
      <svg className="h-8 w-8 shrink-0" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <path d="M32 4 56 18v28L32 60 8 46V18L32 4Z" className="fill-neutral-950 dark:fill-neutral-100" />
        <path d="M32 12 49 22v20L32 52 15 42V22L32 12Z" className="fill-white dark:fill-neutral-900" />
        <path
          d="m22 34 13-10 2 19-15-9Z"
          className="stroke-neutral-800 dark:stroke-neutral-300"
          strokeWidth="3.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="22" cy="34" r="5.4" className="fill-neutral-950 dark:fill-neutral-100" />
        <circle cx="35" cy="24" r="4.5" className="fill-neutral-600 dark:fill-neutral-400" />
        <circle cx="37" cy="43" r="4.5" className="fill-neutral-700 dark:fill-neutral-300" />
      </svg>
      <span className="defnet-wordmark text-[14px]">DefendNet</span>
    </span>
  );
}

// ------------------------------------------------------------ data labels

/** Says where a number comes from. Every page and panel uses one. */
export function SourceBadge({ source }: { source: "live" | "simulated" }) {
  if (source === "live") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-success/10 px-2.5 py-1 text-[11px] font-semibold text-success">
        <span className="relative flex h-2 w-2">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-success opacity-60" />
          <span className="relative inline-flex h-2 w-2 rounded-full bg-success" />
        </span>
        Live data
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-primary/10 px-2.5 py-1 text-[11px] font-semibold text-primary">
      <FlaskConical className="h-3 w-3" />
      Simulated · digital twin
    </span>
  );
}

export function PageHeader({
  title,
  description,
  source,
  actions,
}: {
  title: string;
  description: string;
  source: "live" | "simulated";
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <SourceBadge source={source} />
        <h1 className="mt-2 font-display text-2xl font-semibold">{title}</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/** One clear sentence that answers "so what?" before the detail. */
export function Headline({ children, tone = "primary" }: { children: ReactNode; tone?: "primary" | "destructive" | "success" | "muted" }) {
  const toneClass =
    tone === "destructive"
      ? "border-destructive/30 bg-destructive/5"
      : tone === "success"
        ? "border-success/30 bg-success/5"
        : tone === "muted"
          ? "border-hairline bg-pearl"
          : "border-primary/30 bg-primary/5";
  return <div className={`rounded-lg border px-5 py-4 text-[15px] leading-relaxed ${toneClass}`}>{children}</div>;
}

export function EmptyState({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="p-6">
      <p className="text-sm font-semibold">{title}</p>
      <div className="mt-1 text-sm text-muted-foreground">{children}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

// ---------------------------------------------------------- notifications

function NotificationsBell() {
  const [open, setOpen] = useState(false);
  const seen = useRef<Set<string> | null>(null);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const notifications = useQuery({
    queryKey: ["notifications"],
    queryFn: api.fetchNotifications,
    refetchInterval: 10000,
    refetchIntervalInBackground: false,
    placeholderData: (previousData) => previousData,
  });
  const markAll = useMutation({
    mutationFn: api.markAllNotificationsRead,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["notifications"] }),
  });
  const clearAll = useMutation({
    mutationFn: api.clearAllNotifications,
    onSuccess: () => {
      toast.dismiss();
      queryClient.invalidateQueries({ queryKey: ["notifications"] });
      setOpen(false);
    },
  });
  const rows = notifications.data?.notifications ?? [];
  const unread = notifications.data?.unread_count ?? 0;
  useEffect(() => {
    if (!open) return;
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [open]);
  useEffect(() => {
    const ids = new Set(rows.map((row) => row.notification_id));
    if (!seen.current) {
      seen.current = ids;
      return;
    }
    // Only critical events pop up (at most 3 at a time); everything else waits in the bell.
    rows
      .filter((row) => !seen.current!.has(row.notification_id) && row.severity === "critical")
      .slice(0, 3)
      .forEach((row) =>
        toast(row.title, { description: row.message, duration: 8000, id: row.notification_id }),
      );
    seen.current = ids;
  }, [rows]);
  return (
    <div className="relative">
      <button
        onClick={() => setOpen((value) => !value)}
        className="relative flex h-9 w-9 items-center justify-center rounded-full bg-pearl text-secondary-foreground transition-colors hover:bg-white hover:text-foreground dark:hover:bg-pearl"
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <Bell className="h-4 w-4" />
        {unread > 0 && (
          <span className="absolute -right-1 -top-1 min-w-[18px] rounded-full bg-destructive px-1 text-center text-[10px] font-semibold leading-[18px] text-white">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>
      {open && (
        <div
          role="dialog"
          aria-label="Notifications"
          className="absolute right-0 top-11 z-50 w-[min(360px,calc(100vw-1rem))] animate-in fade-in slide-in-from-top-2 overflow-hidden rounded-lg border border-hairline bg-card shadow-xl duration-200"
        >
          <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
            <span className="text-sm font-semibold">Notifications</span>
            <div className="flex gap-3">
              <button onClick={() => markAll.mutate()} className="text-[11px] text-primary hover:text-foreground">
                Mark all read
              </button>
              <button onClick={() => clearAll.mutate()} className="text-[11px] text-destructive hover:text-foreground">
                Clear all
              </button>
            </div>
          </div>
          <div className="max-h-[420px] overflow-y-auto">
            {rows.length === 0 && <p className="p-4 text-sm text-muted-foreground">No notifications yet.</p>}
            {rows.map((row) => (
              <button
                key={row.notification_id}
                onClick={() => {
                  api
                    .markNotificationRead(row.notification_id)
                    .then(() => queryClient.invalidateQueries({ queryKey: ["notifications"] }));
                  if (row.endpoint_id) navigate({ to: "/telemetry" });
                  setOpen(false);
                }}
                className={`block w-full border-b border-hairline px-4 py-3 text-left transition-colors hover:bg-white dark:hover:bg-pearl ${!row.read_at ? "bg-primary/5" : ""}`}
              >
                <p className={`text-xs font-semibold ${row.severity === "critical" ? "text-destructive" : "text-foreground"}`}>
                  {row.title}
                </p>
                <p className="mt-1 text-[11px] text-muted-foreground">{row.message}</p>
                <p className="mt-1 text-[10px] text-muted-foreground">{new Date(row.created_at).toLocaleString()}</p>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ shell

function SidebarNav({ path, onNavigate }: { path: string; onNavigate?: () => void }) {
  const { role, setRole } = useRole();
  return (
    <div className="flex h-full flex-col">
      <nav aria-label="Main" className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.id}>
            <p className="flex items-center gap-2 px-3 text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              <span className={`h-1.5 w-1.5 rounded-full ${group.id === "live" ? "bg-success" : "bg-primary"}`} />
              {group.label}
            </p>
            <ul className="mt-2 space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = item.to === path;
                return (
                  <li key={item.to}>
                    <Link
                      to={item.to}
                      onClick={onNavigate}
                      aria-current={active ? "page" : undefined}
                      className={`flex items-start gap-3 rounded-md px-3 py-2 transition-colors ${active ? "bg-primary/10 text-foreground" : "text-secondary-foreground hover:bg-pearl hover:text-foreground"}`}
                    >
                      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${active ? "text-primary" : ""}`} strokeWidth={1.8} />
                      <span className="min-w-0">
                        <span className="block text-[13px] font-semibold">{item.label}</span>
                        <span className="block text-[11px] text-muted-foreground">{item.hint}</span>
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className="border-t border-hairline p-4">
        <label className="block text-[11px] font-semibold text-muted-foreground">
          View as
          <select
            value={role}
            onChange={(event) => setRole(event.target.value as Role)}
            className="mt-1 block w-full rounded-md border border-hairline bg-card px-2.5 py-1.5 text-[12px] text-foreground"
          >
            {ROLES.map((r) => (
              <option key={r.id} value={r.id}>
                {r.label}
              </option>
            ))}
          </select>
        </label>
        <p className="mt-2 text-[10px] leading-snug text-muted-foreground">
          Hides actions this role cannot take. The server still checks your API key for every response action.
        </p>
      </div>
    </div>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { theme, toggle } = useTheme();
  const path = useRouterState({ select: (s) => s.location.pathname });
  const [mobileOpen, setMobileOpen] = useState(false);
  useEffect(() => setMobileOpen(false), [path]);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
  return (
    <div className="min-h-screen bg-background">
      <aside className="defnet-nav-surface fixed inset-y-0 left-0 z-30 hidden w-64 border-r border-hairline lg:block">
        <div className="flex h-16 items-center border-b border-hairline px-5">
          <Link to="/" aria-label="DefendNet overview">
            <DefendNetMark />
          </Link>
        </div>
        <div className="h-[calc(100%-4rem)]">
          <SidebarNav path={path} />
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-label="Navigation">
          <button className="absolute inset-0 bg-black/40" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />
          <div className="defnet-nav-surface absolute inset-y-0 left-0 w-72 max-w-[85vw] animate-in slide-in-from-left border-r border-hairline shadow-xl duration-200">
            <div className="flex h-16 items-center justify-between border-b border-hairline px-5">
              <DefendNetMark />
              <button onClick={() => setMobileOpen(false)} aria-label="Close navigation" className="rounded-full p-2 hover:bg-pearl">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="h-[calc(100%-4rem)]">
              <SidebarNav path={path} onNavigate={() => setMobileOpen(false)} />
            </div>
          </div>
        </div>
      )}

      <div className="lg:pl-64">
        <header className="defnet-nav-surface sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-hairline px-5 lg:px-8">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
            className="flex h-9 w-9 items-center justify-center rounded-full bg-pearl text-secondary-foreground hover:text-foreground lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>
          <span className="lg:hidden">
            <DefendNetMark />
          </span>
          <div className="ml-auto flex items-center gap-2">
            <NotificationsBell />
            <button
              type="button"
              onClick={toggle}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="flex h-9 w-9 items-center justify-center rounded-full bg-pearl text-secondary-foreground transition-colors hover:bg-white hover:text-foreground dark:hover:bg-pearl"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>
        <main className="min-w-0 px-5 py-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1400px]">{children}</div>
        </main>
      </div>
    </div>
  );
}

export function Metric({
  label,
  value,
  sub,
  tone = "ink",
}: {
  label: string;
  value: string;
  sub?: string;
  tone?: "ink" | "primary" | "destructive" | "warning" | "success";
}) {
  const toneClass =
    tone === "primary"
      ? "text-primary"
      : tone === "destructive"
        ? "text-destructive"
        : tone === "warning"
          ? "text-warning"
          : tone === "success"
            ? "text-success"
            : "text-foreground";
  return (
    <div className="panel p-5">
      <p className="eyebrow">{label}</p>
      <p className={`mt-2 font-display text-[32px] font-semibold leading-none tabular ${toneClass}`}>{value}</p>
      {sub && <p className="mt-2 text-[12px] text-muted-foreground">{sub}</p>}
    </div>
  );
}

export function Panel({
  title,
  action,
  children,
  className = "",
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel overflow-hidden ${className}`}>
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-3">
        <h2 className="font-display text-[14px] font-semibold">{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Locked({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-md bg-pearl px-4 py-3 text-[13px] text-secondary-foreground">
      <span className="mr-2 rounded-sm bg-chip px-1.5 py-0.5 text-[11px] uppercase tracking-wide">Restricted</span>
      {children}
    </div>
  );
}

/** Shared select used for topology / engine pickers. */
export function Picker<T extends string>({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: Array<{ value: T; label: string; disabled?: boolean }>;
}) {
  return (
    <label className="block text-[12px] text-muted-foreground">
      {label}
      <select
        value={value}
        onChange={(event) => onChange(event.target.value as T)}
        className="mt-1 block w-full min-w-[180px] rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
      >
        {options.map((option) => (
          <option key={option.value} value={option.value} disabled={option.disabled}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export const TOPOLOGY_LABELS: Record<string, string> = {
  small_office_10n: "Small office (10 nodes)",
  enterprise_20n: "Enterprise (20 nodes)",
  cloud_hybrid_30n: "Cloud hybrid (30 nodes)",
};

export const topologyLabel = (key: string) => TOPOLOGY_LABELS[key] ?? key;
