import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Laptop, Lock, Radar, Search } from "lucide-react";
import { buttonPrimary, buttonQuiet, EmptyState, Locked, PageHeader, Shell } from "@/components/soc/Shell";
import { ChartCard, Donut, HBars, StatTile } from "@/components/soc/Charts";
import { NetworkFlow } from "@/components/soc/NetworkFlow";
import {
  useCancelEnrollmentCode,
  useCreateEnrollmentCode,
  useEndpointCommand,
  useEndpoints,
  useEnrollmentCodes,
  useRealityTopology,
  useRemoveEndpoint,
  useResolveIncident,
  useRevokeEndpointKey,
  useServerLink,
  useTelemetryEvents,
} from "@/hooks/use-api";
import type { EndpointAgent, TelemetryEvent } from "@/lib/api";
import { can, useRole } from "@/lib/rbac";

export const Route = createFileRoute("/telemetry")({
  head: () => ({
    meta: [
      { title: "Endpoints — DefendNet" },
      { name: "description", content: "Laptops running a DefendNet agent, their detections, and authenticated response actions." },
    ],
  }),
  component: Telemetry,
});

const TOPOLOGY = "enterprise_20n";
const ATTENTION_STATES = ["warning", "compromised", "critical", "affected"];
const KEY_STORE = "defendnet-response-key";

type Status = "detection" | "attention" | "quarantined" | "reporting" | "offline";
const STATUS: Record<Status, { label: string; color: string }> = {
  detection: { label: "Detection", color: "var(--chart-2)" },
  attention: { label: "Needs attention", color: "var(--chart-4)" },
  quarantined: { label: "Quarantined", color: "var(--chart-1)" },
  reporting: { label: "Reporting", color: "var(--chart-3)" },
  offline: { label: "Offline", color: "var(--chart-neutral)" },
};

function statusOf(e: EndpointAgent): Status {
  if (e.quarantined) return "quarantined";
  if (e.security_state === "compromised" || e.security_state === "affected") return "detection";
  if (ATTENTION_STATES.includes(e.security_state ?? "")) return "attention";
  return e.status === "active" ? "reporting" : "offline";
}

function isSimulatedDetection(event: TelemetryEvent) {
  const raw = event.raw ?? {};
  return raw["simulated_detection"] === true || raw["provenance"] === "safe_local_simulator";
}

function eventLabel(event: TelemetryEvent) {
  if (event.event_type === "malware_detected") return isSimulatedDetection(event) ? "Demo detection (harmless)" : "Defender detection";
  if (event.event_type === "user_report") return "Reported by laptop user";
  const text = event.event_type.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function eventEvidence(event: TelemetryEvent) {
  const raw = event.raw ?? {};
  const threat = typeof raw["threat_name"] === "string" ? raw["threat_name"] : null;
  const path = typeof raw["path"] === "string" ? raw["path"] : null;
  if (threat && path) return `${threat}, ${path}`;
  return threat ?? path ?? `to ${event.target_node}`;
}

function ageLabel(seconds: number | null | undefined) {
  if (seconds == null) return "never";
  if (seconds < 60) return `${Math.round(seconds)} s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  return `${Math.round(seconds / 3600)} h ago`;
}

function agentKind(e: EndpointAgent) {
  const mode = e.metadata["telemetry_mode"];
  if (mode === "sysmon_forwarder") return "Sysmon forwarder";
  if (mode === "defender_polling") return "Defender agent";
  if (mode === "heartbeat_only") return "Heartbeat only";
  return "Agent";
}

function StatusDot({ status }: { status: Status }) {
  return <i className="inline-block h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: STATUS[status].color }} aria-hidden="true" />;
}

// ------------------------------------------------------------ action dialog

type PendingAction = {
  title: string;
  explain: string;
  confirm: string;
  run: (key: string, reason: string) => Promise<unknown>;
};

function ActionDialog({ action, onClose }: { action: PendingAction; onClose: () => void }) {
  const [key, setKey] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    try {
      setKey(window.sessionStorage.getItem(KEY_STORE) ?? "");
    } catch {
      /* not remembered */
    }
  }, []);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await action.run(key.trim(), reason.trim());
      try {
        window.sessionStorage.setItem(KEY_STORE, key.trim());
      } catch {
        /* not remembered */
      }
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div role="dialog" aria-modal="true" aria-labelledby="action-title" className="animate-in fade-in zoom-in-95 duration-150 w-full max-w-md rounded-xl border border-border bg-card p-6 shadow-xl">
        <h2 id="action-title" className="text-[18px] font-semibold">
          {action.title}
        </h2>
        <p className="mt-1 text-[14px] text-muted-foreground">{action.explain}</p>
        <label className="mt-5 block text-[13px] font-medium">
          Reason
          <input
            autoFocus
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Saved in the audit log"
            className="mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] font-normal"
          />
        </label>
        <label className="mt-3 block text-[13px] font-medium">
          Response key
          <input
            type="password"
            autoComplete="off"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="Architect or analyst key"
            className="mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] font-normal"
          />
          <span className="mt-1 block text-[12px] font-normal text-muted-foreground">
            Remembered until you close this browser tab. The server decides your role from it.
          </span>
        </label>
        {error && <p className="mt-3 text-[13px] text-attack">{error}</p>}
        <div className="mt-6 flex justify-end gap-2">
          <button onClick={onClose} className={buttonQuiet}>
            Cancel
          </button>
          <button disabled={busy || reason.length < 3 || !key.trim()} onClick={submit} className={buttonPrimary}>
            {busy ? "Sending…" : action.confirm}
          </button>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------- add laptop dialog

function storedKey() {
  try {
    return window.sessionStorage.getItem(KEY_STORE) ?? "";
  } catch {
    return "";
  }
}

const EXPIRY_CHOICES = [
  { hours: 24, label: "1 day" },
  { hours: 72, label: "3 days" },
  { hours: 168, label: "7 days" },
];

function shortDate(iso: string | null | undefined) {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function EnrollDialog({ requestedBy, onClose }: { requestedBy: string; onClose: () => void }) {
  const [key, setKey] = useState("");
  const [label, setLabel] = useState("");
  const [hours, setHours] = useState(72);
  const [created, setCreated] = useState<{ code: string; label: string; expires: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const create = useCreateEnrollmentCode();
  const cancel = useCancelEnrollmentCode();
  const codes = useEnrollmentCodes(key.trim());
  const open = (codes.data?.codes ?? []).filter((c) => c.state === "active");

  useEffect(() => setKey(storedKey()), []);

  const submit = async () => {
    setError(null);
    try {
      const result = await create.mutateAsync({ label: label.trim(), requestedBy, expiresHours: hours, responseKey: key.trim() });
      try {
        window.sessionStorage.setItem(KEY_STORE, key.trim());
      } catch {
        /* not remembered */
      }
      setCreated({ code: result.code, label: result.enrollment.label, expires: result.enrollment.expires_at });
      setCopied(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const copy = async () => {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.code);
      setCopied(true);
    } catch {
      setError("Couldn't copy automatically. Select the code and copy it by hand.");
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div role="dialog" aria-modal="true" aria-labelledby="enroll-title" className="animate-in fade-in zoom-in-95 duration-150 max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-border bg-card p-6 shadow-xl">
        <h2 id="enroll-title" className="text-[18px] font-semibold">
          Add a laptop
        </h2>
        {created ? (
          <>
            <p className="mt-1 text-[14px] text-muted-foreground">
              Give this one-time code to the person setting up {created.label ? <strong>{created.label}</strong> : "the laptop"}. It is shown only now.
            </p>
            <div className="mt-5 flex items-center gap-3 rounded-lg border border-border bg-pearl p-4">
              <code className="flex-1 select-all font-mono text-[24px] font-semibold tracking-[0.12em]">{created.code}</code>
              <button onClick={copy} className={buttonQuiet}>
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <p className="mt-2 text-[12px] text-muted-foreground">Works once, until {shortDate(created.expires)}.</p>
            <ol className="mt-4 list-decimal space-y-1 pl-5 text-[14px]">
              <li>On the laptop, install Tailscale and sign in with the company account.</li>
              <li>Run DefendNetSetup.exe and type this code in “Enrollment code from IT”.</li>
              <li>The laptop gets its own key and appears here within a minute. You can revoke that key alone at any time.</li>
            </ol>
            <p className="mt-3 text-[12px] text-muted-foreground">
              Unattended install: <code className="font-mono">DefendNetSetup.exe /quiet /sysmon /code={created.code}</code>
            </p>
          </>
        ) : (
          <>
            <p className="mt-1 text-[14px] text-muted-foreground">
              Creates a one-time enrollment code. The laptop's setup swaps it for the laptop's own key, so no shared key leaves this office.
            </p>
            <label className="mt-5 block text-[13px] font-medium">
              Who or what is this laptop for?
              <input
                autoFocus
                value={label}
                maxLength={120}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="For example: Priya, sales laptop"
                className="mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] font-normal"
              />
            </label>
            <fieldset className="mt-3">
              <legend className="text-[13px] font-medium">Code expires after</legend>
              <div className="mt-1 flex gap-2">
                {EXPIRY_CHOICES.map((c) => (
                  <button
                    key={c.hours}
                    type="button"
                    aria-pressed={hours === c.hours}
                    onClick={() => setHours(c.hours)}
                    className={`rounded-md border px-3 py-1.5 text-[13px] ${hours === c.hours ? "border-foreground bg-muted font-medium" : "border-input hover:bg-pearl"}`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </fieldset>
            <label className="mt-3 block text-[13px] font-medium">
              Response key
              <input
                type="password"
                autoComplete="off"
                value={key}
                onChange={(e) => setKey(e.target.value)}
                placeholder="Architect or analyst key"
                className="mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] font-normal"
              />
            </label>
          </>
        )}
        {error && <p className="mt-3 text-[13px] text-attack">{error}</p>}

        {open.length > 0 && (
          <div className="mt-6 border-t border-border pt-4">
            <h3 className="text-[13px] font-medium">Codes not used yet</h3>
            <ul className="mt-2 divide-y divide-hairline text-[13px]">
              {open.map((c) => (
                <li key={c.code_id} className="flex items-center justify-between gap-3 py-2">
                  <span className="min-w-0">
                    <span className="block truncate">{c.label || "No label"}</span>
                    <span className="block text-[12px] text-muted-foreground">
                      by {c.created_by}, expires {shortDate(c.expires_at)}
                    </span>
                  </span>
                  <button
                    className={buttonQuiet}
                    disabled={cancel.isPending}
                    onClick={() => cancel.mutate({ codeId: c.code_id, responseKey: key.trim() })}
                  >
                    Cancel code
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-6 flex justify-end gap-2">
          {created ? (
            <>
              <button onClick={() => setCreated(null)} className={buttonQuiet}>
                Another code
              </button>
              <button onClick={onClose} className={buttonPrimary}>
                Done
              </button>
            </>
          ) : (
            <>
              <button onClick={onClose} className={buttonQuiet}>
                Close
              </button>
              <button disabled={create.isPending || !key.trim()} onClick={submit} className={buttonPrimary}>
                {create.isPending ? "Creating…" : "Create code"}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

const KEY_LABEL: Record<NonNullable<EndpointAgent["key_state"]>, string> = {
  own: "Own key",
  revoked: "Revoked",
  shared: "Shared key",
};

// ---------------------------------------------------------------- page

function Telemetry() {
  const { role } = useRole();
  const allowedToRespond = can.respondToEndpoint(role);
  const [live, setLive] = useState(true);
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [enrolling, setEnrolling] = useState(false);

  const endpointQuery = useEndpoints(TOPOLOGY, live);
  const eventQuery = useTelemetryEvents(TOPOLOGY, live);
  const observed = useRealityTopology(TOPOLOGY);
  const command = useEndpointCommand();
  const resolveIncident = useResolveIncident();
  const serverLink = useServerLink();
  const removeEndpoint = useRemoveEndpoint();
  const revokeKey = useRevokeEndpointKey();

  const endpoints = endpointQuery.data?.endpoints ?? [];
  const ids = new Set(endpoints.map((e) => e.endpoint_id));
  const events = (eventQuery.data?.events ?? []).filter((e) => ids.has(e.source_node));
  const detections = events.filter((e) => e.event_type === "malware_detected");
  const demoDetections = detections.filter(isSimulatedDetection).length;
  const order: Status[] = ["detection", "attention", "quarantined", "reporting", "offline"];
  const sorted = [...endpoints].sort((a, b) => order.indexOf(statusOf(a)) - order.indexOf(statusOf(b)));
  const filtered = sorted.filter((e) => `${e.hostname} ${e.endpoint_id} ${e.ip_address ?? ""}`.toLowerCase().includes(query.toLowerCase()));
  const selected = endpoints.find((e) => e.endpoint_id === selectedId) ?? sorted[0] ?? null;
  const selectedEvents = selected ? events.filter((e) => e.source_node === selected.endpoint_id) : [];

  const counts = order.map((s) => ({ status: s, n: endpoints.filter((e) => statusOf(e) === s).length }));
  const eventTypes = useMemo(() => {
    const m = new Map<string, number>();
    for (const e of events) m.set(eventLabel(e), (m.get(eventLabel(e)) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  }, [events]);
  const loadError = endpointQuery.error || eventQuery.error;
  const attention = counts[0]!.n + counts[1]!.n;
  const reporting = endpoints.filter((e) => e.status === "active").length;

  const quarantineAction = (e: EndpointAgent): PendingAction => {
    const lift = e.quarantined;
    return {
      title: lift ? `Lift quarantine on ${e.hostname}` : `Quarantine ${e.hostname}`,
      explain: lift
        ? "The laptop reopens its protected ports once it confirms the command."
        : "The laptop blocks its protected ports (SMB, RDP and others) with Windows Firewall rules once it confirms the command.",
      confirm: lift ? "Lift quarantine" : "Quarantine laptop",
      run: (key, reason) =>
        command.mutateAsync({ endpointId: e.endpoint_id, action: lift ? "restore" : "quarantine", reason, requestedBy: role, responseKey: key }),
    };
  };

  const removeAction = (e: EndpointAgent): PendingAction => ({
    title: `Remove ${e.hostname}`,
    explain:
      "Deletes this laptop from DefendNet with everything it sent: events, user reports, alerts and command history. " +
      "This can't be undone. " +
      (e.key_state === "shared"
        ? "If the agent is still installed, the laptop reappears at its next check-in (it uses the shared key), so uninstall it first (Settings → Apps → DefendNet Agent)."
        : "Its own key is deleted too, so it can't report again until it is enrolled with a new code. Uninstall the agent on it as well (Settings → Apps → DefendNet Agent)."),
    confirm: "Remove laptop",
    run: (key, reason) =>
      removeEndpoint
        .mutateAsync({ endpointId: e.endpoint_id, reason, requestedBy: role, responseKey: key })
        .then(() => setSelectedId(null)),
  });

  const revokeAction = (e: EndpointAgent): PendingAction => ({
    title: `Revoke the key of ${e.hostname}`,
    explain:
      "The laptop's own key stops working at once: it can no longer report or receive commands (including lifting a quarantine). " +
      "Other laptops are not affected. To bring it back, create a new code with Add laptop and run setup on it again.",
    confirm: "Revoke key",
    run: (key, reason) => revokeKey.mutateAsync({ endpointId: e.endpoint_id, reason, requestedBy: role, responseKey: key }),
  });

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="live"
          sourceDetail={live ? "Live data, refreshed every 3 seconds" : "Live updates paused"}
          title="Endpoints"
          description="Laptops running a DefendNet agent, what they detected, and the response actions you can take on them."
          actions={
            <div className="flex flex-wrap gap-2">
              <button onClick={() => setLive((v) => !v)} className={buttonQuiet}>
                {live ? "Pause updates" : "Resume updates"}
              </button>
              {allowedToRespond && (
                <button onClick={() => setEnrolling(true)} className={buttonPrimary}>
                  Add laptop
                </button>
              )}
            </div>
          }
        />

        {loadError && <p role="alert" className="text-attack">Live data unavailable: {loadError.message}</p>}

        {endpoints.length === 0 ? (
          <section className="panel">
            <EmptyState title="No laptop has connected to this server yet.">
              To connect a company laptop, click Add laptop for a one-time code, then run DefendNetSetup.exe on the laptop. For a harmless demo detection, run DefendNet-Judges-Virus-Demo.zip (Windows) or DefendNet-Mac-Judges-Demo.zip (Mac) from
              tools\endpoint_heartbeat\dist. To demonstrate quarantine, install the Sysmon forwarder bundle on a Windows laptop.
            </EmptyState>
          </section>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile label="Laptops reporting" value={`${reporting} of ${endpoints.length}`} note="heartbeat in the last 30 seconds" icon={Laptop} />
              <StatTile label="Need attention" value={String(attention)} note="detections or warnings" icon={AlertTriangle} />
              <StatTile
                label="Detections"
                value={String(detections.length)}
                note={`${detections.length - demoDetections} from Defender, ${demoDetections} harmless demo`}
                icon={Radar}
              />
              <StatTile label="Quarantined" value={String(counts[2]!.n)} note="confirmed by the laptop" icon={Lock} />
            </div>

            {/* ------------------------------------------------ split view */}
            <div className="grid gap-4 xl:grid-cols-[minmax(280px,0.9fr)_minmax(0,1.6fr)]">
              <section className="panel flex flex-col">
                <div className="border-b border-border p-3">
                  <label className="relative block">
                    <span className="sr-only">Search laptops</span>
                    <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                    <input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Search by name or IP"
                      className="w-full rounded-md border border-input bg-card py-2 pl-9 pr-3 text-[14px]"
                    />
                  </label>
                </div>
                <ul className="max-h-[460px] flex-1 divide-y divide-hairline overflow-y-auto" aria-label="Laptops">
                  {filtered.map((e) => {
                    const st = statusOf(e);
                    const active = selected?.endpoint_id === e.endpoint_id;
                    return (
                      <li key={e.endpoint_id}>
                        <button
                          onClick={() => setSelectedId(e.endpoint_id)}
                          aria-current={active ? "true" : undefined}
                          className={`flex w-full items-center gap-3 px-4 py-3 text-left ${active ? "bg-muted" : "hover:bg-pearl"}`}
                        >
                          <StatusDot status={st} />
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[14px] font-medium">{e.hostname}</span>
                            <span className="block truncate text-[12px] text-muted-foreground">
                              {STATUS[st].label}, {agentKind(e).toLowerCase()}
                            </span>
                          </span>
                          <span className="shrink-0 text-[12px] text-muted-foreground">{ageLabel(e.seconds_since_last_seen)}</span>
                        </button>
                      </li>
                    );
                  })}
                  {filtered.length === 0 && <li className="px-4 py-6 text-[13px] text-muted-foreground">No laptop matches “{query}”.</li>}
                </ul>
              </section>

              {selected && (
                <section key={selected.endpoint_id} className="dn-fade panel p-6" aria-label={`${selected.hostname} details`}>
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <h2 className="text-[22px] font-semibold">{selected.hostname}</h2>
                      <p className="mt-1 flex items-center gap-2 text-[13px] text-muted-foreground">
                        <StatusDot status={statusOf(selected)} />
                        {STATUS[statusOf(selected)].label}, last seen {ageLabel(selected.seconds_since_last_seen)}
                      </p>
                    </div>
                    {allowedToRespond && (
                      <div className="flex flex-wrap gap-2">
                        {ATTENTION_STATES.includes(selected.security_state ?? "") && (
                          <button
                            className={buttonQuiet}
                            onClick={() =>
                              setPending({
                                title: selected.server_link_disconnected ? `Reconnect ${selected.hostname}` : `Disconnect ${selected.hostname}`,
                                explain: selected.server_link_disconnected
                                  ? "The laptop's link to the DefendNet server is restored."
                                  : "The laptop's link to the DefendNet server is cut so it cannot reach the server network.",
                                confirm: selected.server_link_disconnected ? "Reconnect" : "Disconnect",
                                run: (key, reason) =>
                                  serverLink.mutateAsync({
                                    endpointId: selected.endpoint_id,
                                    disconnected: !selected.server_link_disconnected,
                                    requestedBy: role,
                                    reason,
                                    responseKey: key,
                                  }),
                              })
                            }
                          >
                            {selected.server_link_disconnected ? "Reconnect to server" : "Disconnect from server"}
                          </button>
                        )}
                        {selected.metadata["response_capable"] !== false ? (
                          <button
                            className={buttonPrimary}
                            disabled={
                              selected.status !== "active" ||
                              (!!selected.latest_command && ["pending", "delivered"].includes(selected.latest_command.status))
                            }
                            onClick={() => setPending(quarantineAction(selected))}
                          >
                            {selected.latest_command && ["pending", "delivered"].includes(selected.latest_command.status)
                              ? "Waiting for the laptop"
                              : selected.quarantined
                                ? "Lift quarantine"
                                : "Quarantine"}
                          </button>
                        ) : (
                          <span className="self-center text-[13px] text-muted-foreground">Heartbeat-only agent, can't be quarantined</span>
                        )}
                        <button
                          className={buttonQuiet}
                          disabled={selected.quarantined}
                          title={selected.quarantined ? "Lift the quarantine first: the laptop would keep its firewall rules" : "Remove this laptop and its data from DefendNet"}
                          onClick={() => setPending(removeAction(selected))}
                        >
                          Remove
                        </button>
                        {selected.key_state === "own" && (
                          <button
                            className={buttonQuiet}
                            title="Stop this laptop's own key working, without touching other laptops"
                            onClick={() => setPending(revokeAction(selected))}
                          >
                            Revoke key
                          </button>
                        )}
                      </div>
                    )}
                  </div>

                  <dl className="mt-6 grid grid-cols-2 gap-x-6 gap-y-4 text-[14px] md:grid-cols-4">
                    {[
                      ["Agent", agentKind(selected)],
                      ["Platform", selected.platform || "Unknown"],
                      ["IP address", selected.ip_address || "Unknown"],
                      ["Detections", String(selected.threat_count)],
                      [
                        "Key",
                        selected.key_state === "revoked"
                          ? `Revoked ${shortDate(selected.key_revoked_at)}`
                          : KEY_LABEL[selected.key_state ?? "shared"],
                      ],
                    ].map(([k, v]) => (
                      <div key={k}>
                        <dt className="text-[12px] text-muted-foreground">{k}</dt>
                        <dd className="mt-0.5 truncate">{v}</dd>
                      </div>
                    ))}
                  </dl>

                  {selected.latest_incident && (
                    <div className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-pearl p-4">
                      <div className="text-[14px]">
                        <p className="flex items-center gap-2 font-medium">
                          <StatusDot status="detection" />
                          {selected.latest_incident.source === "simulated" ? "Harmless demo detection" : "Microsoft Defender detection"}
                        </p>
                        <p className="mt-0.5 text-muted-foreground">{selected.latest_incident.summary}</p>
                      </div>
                      {allowedToRespond && (
                        <button
                          className={buttonQuiet}
                          onClick={() =>
                            setPending({
                              title: "Mark the incident resolved",
                              explain: "The laptop returns to healthy unless a new detection arrives.",
                              confirm: "Mark resolved",
                              run: (key, reason) =>
                                resolveIncident.mutateAsync({
                                  incidentId: selected.latest_incident!.incident_id,
                                  resolvedBy: role,
                                  reason,
                                  responseKey: key,
                                }),
                            })
                          }
                        >
                          Mark resolved
                        </button>
                      )}
                    </div>
                  )}
                  {!allowedToRespond && (
                    <div className="mt-6">
                      <Locked>Response actions are available to the SOC Analyst and Security Architect roles.</Locked>
                    </div>
                  )}

                  <h3 className="mt-7 text-[14px] font-semibold">Recent events from this laptop</h3>
                  <ul className="mt-2 max-h-[220px] divide-y divide-hairline overflow-y-auto text-[13px]">
                    {selectedEvents.length === 0 && <li className="py-3 text-muted-foreground">No events yet.</li>}
                    {selectedEvents.slice(0, 20).map((ev) => (
                      <li key={ev.event_id} className="flex flex-wrap items-baseline justify-between gap-2 py-2.5">
                        <span>
                          <span className={ev.event_type === "malware_detected" ? "font-medium" : ""}>{eventLabel(ev)}</span>
                          <span className="text-muted-foreground">: {eventEvidence(ev)}</span>
                        </span>
                        <time className="text-[12px] text-muted-foreground">{new Date(ev.timestamp).toLocaleString()}</time>
                      </li>
                    ))}
                  </ul>
                  {selected.latest_command && (
                    <p className="mt-4 text-[13px] text-muted-foreground">
                      Last command: {selected.latest_command.action}, {selected.latest_command.status}
                      {selected.latest_command.error_message ? ` (${selected.latest_command.error_message})` : ""}
                    </p>
                  )}
                </section>
              )}
            </div>

            {/* ---------------------------------------------------- charts */}
            <div className="grid gap-4 xl:grid-cols-2">
              <ChartCard
                title="Laptop status"
                subtitle={`${endpoints.length} laptops`}
                table={[["Status", "Laptops"], ...counts.map((c) => [STATUS[c.status].label, String(c.n)])]}
              >
                <Donut
                  centerLabel="Laptop status"
                  slices={counts
                    .filter((c) => c.n > 0)
                    .map((c) => ({ label: STATUS[c.status].label, short: STATUS[c.status].label.toLowerCase(), value: c.n, color: STATUS[c.status].color }))}
                />
              </ChartCard>
              <ChartCard
                title="Event types"
                subtitle={`${events.length} events received`}
                table={[["Event type", "Events"], ...eventTypes.map(([k, v]) => [k, String(v)])]}
              >
                {eventTypes.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No events received yet.</p>
                ) : (
                  <HBars color="var(--chart-1)" bars={eventTypes.map(([k, v]) => ({ label: k, value: v, display: String(v) }))} />
                )}
              </ChartCard>
            </div>
          </>
        )}

        <ChartCard title="Connections the agents have seen" subtitle="Network connections reported by the Sysmon forwarder and the Defender agent">
          {(observed.data?.edges ?? []).length === 0 ? (
            <p className="text-[13px] text-muted-foreground">
              No connections observed yet. Heartbeat-only agents (the Mac agent and the Windows heartbeat agent) don't report connections.
            </p>
          ) : (
            <NetworkFlow
              nodes={observed.data?.nodes ?? []}
              edges={observed.data?.edges ?? []}
              rootIds={endpoints.map((e) => e.endpoint_id)}
              columnTitles={["Laptops with an agent", "Seen talking to", "Further connections"]}
              legend={false}
            />
          )}
        </ChartCard>
      </div>
      {pending && <ActionDialog action={pending} onClose={() => setPending(null)} />}
      {enrolling && <EnrollDialog requestedBy={role} onClose={() => setEnrolling(false)} />}
    </Shell>
  );
}
