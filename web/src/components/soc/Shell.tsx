import { Link, useRouterState, useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Bell,
  Moon,
  Sun,
  Menu,
  X,
  LayoutDashboard,
  Laptop,
  Network,
  Route,
  ShieldAlert,
  Wrench,
  BarChart3,
  PanelLeftClose,
  PanelLeftOpen,
  UserCog,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ROLES, useRole, type Role } from "@/lib/rbac";
import { useTheme } from "@/lib/theme";
import * as api from "@/lib/api";

type NavItem = { to: string; label: string; icon: LucideIcon };
type NavGroup = { id: "live" | "simulate" | "fix"; label: string; items: NavItem[] };

/** Navigation follows the workflow: watch live, simulate, then fix. */
export const NAV_GROUPS: NavGroup[] = [
  {
    id: "live",
    label: "Live",
    items: [
      { to: "/", label: "Overview", icon: LayoutDashboard },
      { to: "/telemetry", label: "Endpoints", icon: Laptop },
    ],
  },
  {
    id: "simulate",
    label: "Simulate",
    items: [
      { to: "/topology", label: "Digital twin", icon: Network },
      { to: "/simulation", label: "Attack replay", icon: Route },
      { to: "/exposure", label: "Exposure", icon: ShieldAlert },
    ],
  },
  {
    id: "fix",
    label: "Fix",
    items: [
      { to: "/patches", label: "Patch priorities", icon: Wrench },
      { to: "/benchmark", label: "Benchmark", icon: BarChart3 },
    ],
  },
];

function DefendNetMark({ compact = false, onNav = true }: { compact?: boolean; onNav?: boolean }) {
  return (
    <span className="flex items-center gap-2.5">
      {/* three hosts and the attack route between them */}
      <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${onNav ? "bg-white" : "bg-foreground"}`}>
        <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M5 17 12 6l7 11" stroke={onNav ? "#0a0a0a" : "var(--background)"} strokeWidth="2" strokeLinejoin="round" />
          <circle cx="5" cy="17" r="2.6" fill={onNav ? "#0a0a0a" : "var(--background)"} />
          <circle cx="12" cy="6" r="2.6" fill={onNav ? "#0a0a0a" : "var(--background)"} />
          <circle cx="19" cy="17" r="2.6" fill={onNav ? "#0a0a0a" : "var(--background)"} />
        </svg>
      </span>
      {!compact && <span className={`defnet-wordmark text-[17px] ${onNav ? "text-white" : "text-foreground"}`}>DefendNet</span>}
    </span>
  );
}

// ------------------------------------------------------------ data labels

/** Where the numbers on a page come from. Plain text, no badge. */
export function SourceBadge({ source, detail }: { source: "live" | "simulated"; detail?: string | undefined }) {
  return (
    <span className="inline-flex items-center gap-2 text-[12px] text-muted-foreground">
      {source === "live" ? (
        <i className="inline-block h-2 w-2 rounded-full bg-live" aria-hidden="true" />
      ) : (
        <i className="inline-block h-2 w-2 rotate-45 border-[1.5px] border-foreground" aria-hidden="true" />
      )}
      {detail ?? (source === "live" ? "Live data from endpoint agents" : "Simulated on the digital twin")}
    </span>
  );
}

export function PageHeader({
  title,
  description,
  source,
  sourceDetail,
  actions,
}: {
  title: string;
  description: ReactNode;
  source?: "live" | "simulated" | undefined;
  sourceDetail?: string | undefined;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
      <div
        className={`min-w-0 ${source ? `border-l-[3px] pl-4 ${source === "live" ? "border-live" : "border-foreground"}` : ""}`}
      >
        {source && <SourceBadge source={source} detail={sourceDetail} />}
        <h1 className={`${source ? "mt-1" : ""} text-[30px] font-semibold leading-tight`}>{title}</h1>
        <div className="mt-2 max-w-[68ch] text-[16px] leading-relaxed text-secondary-foreground">{description}</div>
      </div>
      {actions && <div className="flex flex-wrap items-end gap-3">{actions}</div>}
    </header>
  );
}

/** The one sentence that answers "so what?". Plain text, no box. */
export function Headline({
  children,
  tone = "primary",
}: {
  children: ReactNode;
  tone?: "primary" | "destructive" | "success" | "muted";
}) {
  return (
    <p
      className={`max-w-[72ch] text-[18px] leading-relaxed text-foreground ${tone === "destructive" ? "border-l-[3px] border-attack pl-4" : ""}`}
    >
      {children}
    </p>
  );
}

export function EmptyState({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-5 py-6">
      <p className="text-[15px] font-medium">{title}</p>
      <div className="mt-1 max-w-[70ch] text-[14px] text-muted-foreground">{children}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

type FactTone = "plain" | "attack" | "defend" | "live" | "attention";
const FACT_TONE: Record<FactTone, string> = {
  plain: "text-foreground",
  attack: "text-attack",
  defend: "text-defend",
  live: "text-live",
  attention: "text-attention",
};

/** A strip of related figures on one sheet, separated by rules. */
export function Facts({
  items,
}: {
  items: Array<{ label: string; value: string; note?: string | undefined; tone?: FactTone | undefined }>;
}) {
  return (
    <dl className="panel grid grid-cols-2 divide-hairline md:flex md:divide-x">
      {items.map((item) => (
        <div key={item.label} className="min-w-0 flex-1 px-5 py-4">
          <dt className="text-[12px] text-muted-foreground">{item.label}</dt>
          <dd className={`mt-1 text-[24px] font-semibold leading-none tabular ${FACT_TONE[item.tone ?? "plain"]}`}>{item.value}</dd>
          {item.note && <dd className="mt-1.5 text-[12px] text-muted-foreground">{item.note}</dd>}
        </div>
      ))}
    </dl>
  );
}

/** Primary action (blue = defend / act) and quiet secondary action. */
export const buttonPrimary =
  "inline-flex items-center rounded-md bg-primary px-4 py-2 text-[14px] font-medium text-primary-foreground hover:bg-primary-focus disabled:bg-chip disabled:text-muted-foreground";
export const buttonQuiet =
  "inline-flex items-center rounded-md border border-border bg-card px-3 py-2 text-[13px] font-medium text-foreground hover:bg-pearl disabled:text-muted-foreground";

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
    // Only critical events pop up (at most 3 at a time); everything else waits in the list.
    rows
      .filter((row) => !seen.current!.has(row.notification_id) && row.severity === "critical")
      .slice(0, 3)
      .forEach((row) => toast(row.title, { description: row.message, duration: 8000, id: row.notification_id }));
    seen.current = ids;
  }, [rows]);
  return (
    <div className="relative">
      <button
        onClick={() => setOpen((value) => !value)}
        className="relative flex h-9 items-center gap-2 rounded-md px-2.5 text-[13px] text-secondary-foreground hover:bg-pearl hover:text-foreground"
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <Bell className="h-4 w-4" />
        {unread > 0 && <span className="tabular font-medium text-attack">{unread > 99 ? "99+" : unread}</span>}
      </button>
      {open && (
        <div
          role="dialog"
          aria-label="Notifications"
          className="absolute right-0 top-11 z-50 w-[min(380px,calc(100vw-1rem))] overflow-hidden rounded-lg border border-border bg-card shadow-lg"
        >
          <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
            <span className="text-[14px] font-semibold">Notifications</span>
            <div className="flex gap-4 text-[12px]">
              <button onClick={() => markAll.mutate()} className="text-defend hover:underline">
                Mark all as read
              </button>
              <button onClick={() => clearAll.mutate()} className="text-muted-foreground hover:text-foreground hover:underline">
                Clear all
              </button>
            </div>
          </div>
          <div className="max-h-[420px] overflow-y-auto">
            {rows.length === 0 && <p className="p-4 text-[13px] text-muted-foreground">No notifications.</p>}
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
                className={`block w-full border-b border-hairline px-4 py-3 text-left hover:bg-pearl ${!row.read_at ? "border-l-[3px] border-l-defend" : ""}`}
              >
                <p className={`text-[13px] font-medium ${row.severity === "critical" ? "text-attack" : "text-foreground"}`}>{row.title}</p>
                <p className="mt-0.5 text-[12px] text-muted-foreground">{row.message}</p>
                <p className="mt-1 text-[11px] text-muted-foreground">{new Date(row.created_at).toLocaleString()}</p>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ shell

const SIDEBAR_KEY = "defendnet-sidebar-collapsed";

function SidebarNav({
  path,
  collapsed,
  onNavigate,
  onExpand,
}: {
  path: string;
  collapsed: boolean;
  onNavigate?: () => void;
  onExpand?: () => void;
}) {
  const { role, setRole } = useRole();
  return (
    <div className="flex h-full flex-col">
      <nav aria-label="Main" className={`flex-1 space-y-5 overflow-y-auto py-5 ${collapsed ? "px-2" : "px-3"}`}>
        {NAV_GROUPS.map((group) => (
          <div key={group.id}>
            {collapsed ? (
              <div className="mx-2 mb-2 border-t border-white/10" aria-hidden="true" />
            ) : (
              <p className="px-3 pb-1.5 text-[12px] font-medium text-nav-muted">{group.label}</p>
            )}
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const active = item.to === path;
                const Icon = item.icon;
                return (
                  <li key={item.to}>
                    <Link
                      to={item.to}
                      onClick={onNavigate}
                      aria-current={active ? "page" : undefined}
                      title={collapsed ? item.label : undefined}
                      aria-label={collapsed ? item.label : undefined}
                      className={`group flex items-center gap-3 rounded-lg text-[14px] ${collapsed ? "justify-center px-0 py-2.5" : "px-3 py-2"} ${
                        active ? "bg-nav-active font-medium text-white" : "text-nav-foreground hover:bg-white/5 hover:text-white"
                      }`}
                    >
                      <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? "text-nav-accent" : ""}`} strokeWidth={1.8} />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className={`border-t border-white/10 py-4 ${collapsed ? "px-2" : "px-5"}`}>
        {collapsed ? (
          <button
            type="button"
            onClick={onExpand}
            title={`Viewing as ${ROLES.find((r) => r.id === role)?.label}. Expand to change.`}
            aria-label="Change role"
            className="flex w-full justify-center rounded-lg py-2.5 text-nav-foreground hover:bg-white/5 hover:text-white"
          >
            <UserCog className="h-[18px] w-[18px]" strokeWidth={1.8} />
          </button>
        ) : (
          <>
            <label className="block text-[12px] text-nav-muted">
              Viewing as
              <select
                value={role}
                onChange={(event) => setRole(event.target.value as Role)}
                className="mt-1 block w-full rounded-md border border-white/15 bg-nav-active px-2.5 py-1.5 text-[13px] text-white"
              >
                {ROLES.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
            <p className="mt-2 text-[12px] leading-snug text-nav-muted">Hides actions this role can't take. The server still checks your API key.</p>
          </>
        )}
      </div>
    </div>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { theme, toggle } = useTheme();
  const path = useRouterState({ select: (s) => s.location.pathname });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  useEffect(() => {
    try {
      setCollapsed(window.localStorage.getItem(SIDEBAR_KEY) === "1");
    } catch {
      /* storage unavailable: start expanded */
    }
  }, []);
  const setCollapsedRemembered = (value: boolean) => {
    setCollapsed(value);
    try {
      window.localStorage.setItem(SIDEBAR_KEY, value ? "1" : "0");
    } catch {
      /* not remembered */
    }
  };
  useEffect(() => setMobileOpen(false), [path]);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
  const width = collapsed ? "lg:w-16" : "lg:w-60";
  const offset = collapsed ? "lg:pl-16" : "lg:pl-60";
  return (
    <div className="min-h-screen bg-background">
      <aside className={`fixed inset-y-0 left-0 z-30 hidden overflow-hidden bg-nav transition-[width] duration-200 ease-out ${width} lg:block`}>
        <div className={`flex h-16 items-center ${collapsed ? "justify-center" : "justify-between px-5"}`}>
          <Link to="/" aria-label="DefendNet overview">
            <DefendNetMark compact={collapsed} />
          </Link>
          {!collapsed && (
            <button
              type="button"
              onClick={() => setCollapsedRemembered(true)}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="rounded-md p-1.5 text-nav-muted hover:bg-white/5 hover:text-white"
            >
              <PanelLeftClose className="h-[18px] w-[18px]" strokeWidth={1.8} />
            </button>
          )}
        </div>
        {collapsed && (
          <div className="flex justify-center pb-1">
            <button
              type="button"
              onClick={() => setCollapsedRemembered(false)}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              className="rounded-md p-1.5 text-nav-muted hover:bg-white/5 hover:text-white"
            >
              <PanelLeftOpen className="h-[18px] w-[18px]" strokeWidth={1.8} />
            </button>
          </div>
        )}
        <div className={collapsed ? "h-[calc(100%-6.25rem)]" : "h-[calc(100%-4rem)]"}>
          <SidebarNav path={path} collapsed={collapsed} onExpand={() => setCollapsedRemembered(false)} />
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-label="Navigation">
          <button className="absolute inset-0 bg-black/50" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />
          <div className="absolute inset-y-0 left-0 w-64 max-w-[85vw] animate-in slide-in-from-left bg-nav duration-200">
            <div className="flex h-16 items-center justify-between px-5">
              <DefendNetMark />
              <button
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation"
                className="rounded-md p-2 text-nav-foreground hover:bg-white/5"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="h-[calc(100%-4rem)]">
              <SidebarNav path={path} collapsed={false} onNavigate={() => setMobileOpen(false)} />
            </div>
          </div>
        </div>
      )}

      <div className={`transition-[padding] duration-200 ease-out ${offset}`}>
        <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-border bg-card/95 px-5 backdrop-blur lg:px-8">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
            className="flex h-9 w-9 items-center justify-center rounded-md hover:bg-pearl lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>
          <span className="lg:hidden">
            <DefendNetMark onNav={false} />
          </span>
          <div className="ml-auto flex items-center gap-1">
            <NotificationsBell />
            <button
              type="button"
              onClick={toggle}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="flex h-9 w-9 items-center justify-center rounded-md text-secondary-foreground hover:bg-pearl hover:text-foreground"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>
        <main className="min-w-0 px-5 pb-16 pt-7 lg:px-8">
          <div className="mx-auto w-full max-w-[1360px]">{children}</div>
        </main>
      </div>
    </div>
  );
}

/** Kept for older callers; new pages use Facts. */
export function Metric({
  label,
  value,
  sub,
}: {
  label: string;
  value: string;
  sub?: string;
  tone?: "ink" | "primary" | "destructive" | "warning" | "success";
}) {
  return <Facts items={[{ label, value, note: sub }]} />;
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
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Locked({ children }: { children: ReactNode }) {
  return <p className="border-l-[3px] border-border pl-3 text-[13px] text-muted-foreground">{children}</p>;
}

/** Shared select used for network / engine pickers. */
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
        className="mt-1 block w-full min-w-[200px] rounded-md border border-border bg-card px-3 py-2 text-[14px] text-foreground"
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
  small_office_10n: "Small office, 10 assets",
  enterprise_20n: "Enterprise, 20 assets",
  cloud_hybrid_30n: "Cloud hybrid, 30 assets",
};

export const topologyLabel = (key: string) => TOPOLOGY_LABELS[key] ?? key;
