import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { EmptyState, Headline, Locked, Metric, PageHeader, Panel, Shell } from "@/components/soc/Shell";
import { MiniMap } from "@/components/soc/MiniMap";
import {
  useEndpointCommand,
  useEndpoints,
  useRealityTopology,
  useResolveIncident,
  useServerLink,
  useTelemetryEvents,
} from "@/hooks/use-api";
import type { EndpointAgent, TelemetryEvent } from "@/lib/api";
import { can, useRole } from "@/lib/rbac";

export const Route = createFileRoute("/telemetry")({
  head: () => ({
    meta: [
      { title: "Endpoints — DefendNet" },
      {
        name: "description",
        content: "Live endpoint agents, Microsoft Defender and demo detections, and authenticated response actions.",
      },
    ],
  }),
  component: Telemetry,
});

const TOPOLOGY = "enterprise_20n";
const ATTENTION_STATES = ["warning", "compromised", "critical", "affected"];

function isSimulatedDetection(event: TelemetryEvent) {
  const raw = event.raw ?? {};
  return raw["simulated_detection"] === true || raw["provenance"] === "safe_local_simulator";
}

function eventEvidence(event: TelemetryEvent) {
  const raw = event.raw ?? {};
  const threat = typeof raw["threat_name"] === "string" ? raw["threat_name"] : null;
  const path = typeof raw["path"] === "string" ? raw["path"] : null;
  if (threat && path) return `${threat} · ${path}`;
  if (threat) return threat;
  if (path) return path;
  return `${event.source_node} → ${event.target_node}`;
}

function eventLabel(event: TelemetryEvent) {
  if (event.event_type === "malware_detected") {
    return isSimulatedDetection(event) ? "Demo detection (safe)" : "Defender detection";
  }
  return event.event_type.replaceAll("_", " ");
}

function ageLabel(seconds: number | null | undefined) {
  if (seconds == null) return "unknown";
  if (seconds < 60) return `${Math.round(seconds)}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  return `${Math.round(seconds / 3600)}h ago`;
}

function endpointTone(endpoint: EndpointAgent) {
  if (endpoint.security_state === "critical") return "bg-primary";
  if (endpoint.security_state === "compromised" || endpoint.security_state === "affected" || endpoint.quarantined)
    return "bg-destructive";
  if (endpoint.security_state === "warning") return "bg-warning";
  if (endpoint.status === "active") return "bg-success";
  return "bg-tile-muted";
}

function agentKind(endpoint: EndpointAgent) {
  const mode = endpoint.metadata["telemetry_mode"];
  if (mode === "sysmon_forwarder") return "Sysmon forwarder";
  if (mode === "defender_polling") return "Defender polling";
  if (mode === "heartbeat_only") return "Heartbeat only";
  return "Agent";
}

function Telemetry() {
  const { role } = useRole();
  const allowedToRespond = can.respondToEndpoint(role);
  const [live, setLive] = useState(true);
  const [responseKey, setResponseKey] = useState("");
  const [reason, setReason] = useState("");

  const endpointQuery = useEndpoints(TOPOLOGY, live);
  const eventQuery = useTelemetryEvents(TOPOLOGY, live);
  const observed = useRealityTopology(TOPOLOGY);
  const command = useEndpointCommand();
  const resolveIncident = useResolveIncident();
  const serverLink = useServerLink();

  const endpoints = endpointQuery.data?.endpoints ?? [];
  const registeredEndpointIds = new Set(endpoints.map((endpoint) => endpoint.endpoint_id));
  const events = (eventQuery.data?.events ?? []).filter((event) => registeredEndpointIds.has(event.source_node));
  const detections = events.filter((event) => event.event_type === "malware_detected");
  const demoDetections = detections.filter(isSimulatedDetection).length;
  const defenderDetections = detections.length - demoDetections;
  const quarantinedCount = endpoints.filter((endpoint) => endpoint.quarantined).length;
  const attention = endpoints.filter((endpoint) => ATTENTION_STATES.includes(endpoint.security_state ?? "healthy"));
  const activeCount = endpoints.filter((endpoint) => endpoint.status === "active").length;
  const loadError = endpointQuery.error || eventQuery.error;
  const reasonOk = reason.trim().length >= 3;
  const keyOk = responseKey.trim().length > 0;
  const actionError = command.error || resolveIncident.error || serverLink.error;
  const observedNodes = observed.data?.nodes ?? [];
  const observedEdges = observed.data?.edges ?? [];

  const requestAction = (endpoint: EndpointAgent, action: "quarantine" | "restore") => {
    const verb = action === "quarantine" ? "block the protected ports on" : "restore the protected ports on";
    if (!window.confirm(`Send a ${action} command to ${endpoint.hostname}? This will ${verb} the endpoint.`)) return;
    command.mutate({ endpointId: endpoint.endpoint_id, action, reason, requestedBy: role, responseKey });
  };

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="live"
          title="Endpoints"
          description="Laptops running a DefendNet agent, what they detected, and the response actions you can take on them."
          actions={
            <button
              onClick={() => setLive((current) => !current)}
              className="rounded-md border border-hairline bg-card px-3 py-2 text-[12px] font-semibold hover:bg-pearl"
            >
              {live ? "Pause live updates" : "Resume live updates"}
            </button>
          }
        />

        {(loadError || actionError) && (
          <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            {loadError ? `Live data unavailable: ${loadError.message}` : `Action failed: ${actionError?.message}`}
          </div>
        )}

        {endpoints.length > 0 && (
          <Headline tone={attention.length ? "destructive" : "success"}>
            {attention.length
              ? `${attention.length} of ${endpoints.length} endpoints need attention: ${attention.map((e) => e.hostname).join(", ")}.`
              : `All ${endpoints.length} endpoints are healthy. ${activeCount} reported in the last 30 seconds.`}
          </Headline>
        )}

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Metric label="Endpoints" value={String(endpoints.length)} sub={`${activeCount} reporting in the last 30 s`} />
          <Metric
            label="Need attention"
            value={String(attention.length)}
            sub="open incidents or warnings"
            tone={attention.length ? "destructive" : "success"}
          />
          <Metric
            label="Detections"
            value={String(detections.length)}
            sub={`${defenderDetections} Microsoft Defender · ${demoDetections} safe demo`}
            tone={defenderDetections ? "destructive" : detections.length ? "warning" : "success"}
          />
          <Metric
            label="Quarantined"
            value={String(quarantinedCount)}
            sub="confirmed by the endpoint"
            tone={quarantinedCount ? "warning" : "success"}
          />
        </div>

        <Panel title="Response authorization">
          {allowedToRespond ? (
            <div className="grid gap-4 p-5 md:grid-cols-2">
              <label className="text-[12px] text-muted-foreground">
                Response API key
                <input
                  type="password"
                  autoComplete="off"
                  value={responseKey}
                  onChange={(event) => setResponseKey(event.target.value)}
                  placeholder="Architect or analyst key from .defendnet-secrets.cmd"
                  className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-foreground"
                />
                <span className="mt-1 block text-[11px]">
                  Required for every action. The server decides your role from this key.
                </span>
              </label>
              <label className="text-[12px] text-muted-foreground">
                Reason (saved in the audit log)
                <input
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder="e.g. Defender flagged a trojan on this laptop"
                  className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-foreground"
                />
              </label>
            </div>
          ) : (
            <div className="p-5">
              <Locked>Response actions are available to SOC Analyst and Security Architect roles.</Locked>
            </div>
          )}
        </Panel>

        <Panel title="Endpoint agents">
          {endpoints.length === 0 ? (
            <EmptyState title="No endpoint agent has connected to this server yet.">
              Run <code>DefendNet-Judges-Virus-Demo.zip</code> (Windows) or <code>DefendNet-Mac-Judges-Demo.zip</code> (Mac) from{" "}
              <code>tools\endpoint_heartbeat\dist</code> for a safe demo detection. For quarantine, install the Sysmon forwarder
              bundle on a Windows laptop.
            </EmptyState>
          ) : (
            <div className="grid gap-4 p-5 sm:grid-cols-2 xl:grid-cols-3">
              {[...endpoints]
                .sort(
                  (a, b) =>
                    Number(ATTENTION_STATES.includes(b.security_state ?? "")) -
                    Number(ATTENTION_STATES.includes(a.security_state ?? "")),
                )
                .map((endpoint) => {
                  const actionPending =
                    endpoint.latest_command && ["pending", "delivered"].includes(endpoint.latest_command.status);
                  // Same rule as the backend: agents that declare response_capable=false cannot be contained.
                  const responseCapable = endpoint.metadata["response_capable"] !== false;
                  const needsAttention = ATTENTION_STATES.includes(endpoint.security_state ?? "");
                  const blockedReason = !allowedToRespond
                    ? null
                    : !keyOk
                      ? "Enter the response API key above."
                      : !reasonOk
                        ? "Enter a reason above."
                        : null;
                  return (
                    <div
                      key={endpoint.endpoint_id}
                      className={`rounded-lg border p-4 ${endpoint.security_state === "critical" ? "border-primary bg-primary/5" : endpoint.security_state === "compromised" || endpoint.security_state === "affected" ? "border-destructive bg-destructive/5" : endpoint.security_state === "warning" ? "border-warning bg-warning/5" : "border-hairline"}`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="truncate text-[13px] font-semibold">{endpoint.hostname}</p>
                          <p className="truncate font-mono text-[11px] text-muted-foreground">{endpoint.endpoint_id}</p>
                        </div>
                        <span className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${endpointTone(endpoint)}`} />
                      </div>
                      <dl className="mt-4 space-y-1.5 text-[12px] text-muted-foreground">
                        <div className="flex justify-between gap-3">
                          <dt>Agent</dt>
                          <dd className="text-right">
                            {agentKind(endpoint)} · {endpoint.agent_version}
                          </dd>
                        </div>
                        <div className="flex justify-between gap-3">
                          <dt>Platform</dt>
                          <dd className="text-right">{endpoint.platform || "unknown"}</dd>
                        </div>
                        <div className="flex justify-between gap-3">
                          <dt>IP address</dt>
                          <dd>{endpoint.ip_address || "unknown"}</dd>
                        </div>
                        <div className="flex justify-between gap-3">
                          <dt>Last heartbeat</dt>
                          <dd>{ageLabel(endpoint.seconds_since_last_seen)}</dd>
                        </div>
                        <div className="flex justify-between gap-3">
                          <dt>Detections</dt>
                          <dd>{endpoint.threat_count}</dd>
                        </div>
                        <div className="flex justify-between gap-3">
                          <dt>Network</dt>
                          <dd>{endpoint.quarantined ? "quarantined" : endpoint.status}</dd>
                        </div>
                      </dl>
                      {endpoint.latest_command && (
                        <p className="mt-3 rounded bg-pearl p-2 text-[11px] text-muted-foreground">
                          Last command: {endpoint.latest_command.action} · {endpoint.latest_command.status}
                          {endpoint.latest_command.error_message ? ` · ${endpoint.latest_command.error_message}` : ""}
                        </p>
                      )}
                      {endpoint.last_error && (
                        <p className="mt-2 text-[11px] text-destructive">Agent error: {endpoint.last_error}</p>
                      )}
                      {endpoint.latest_incident && (
                        <div className="mt-3 rounded bg-destructive/10 p-2 text-[11px] text-destructive">
                          <p className="font-semibold">
                            {endpoint.latest_incident.source === "simulated" ? "Safe demo detection" : "Microsoft Defender detection"}
                          </p>
                          <p>{endpoint.latest_incident.summary}</p>
                          {allowedToRespond && (
                            <button
                              disabled={!keyOk || !reasonOk || resolveIncident.isPending}
                              onClick={() =>
                                resolveIncident.mutate({
                                  incidentId: endpoint.latest_incident!.incident_id,
                                  resolvedBy: role,
                                  reason,
                                  responseKey,
                                })
                              }
                              className="mt-2 rounded bg-foreground px-2 py-1 text-primary-foreground disabled:bg-chip disabled:text-muted-foreground"
                            >
                              Resolve incident
                            </button>
                          )}
                        </div>
                      )}
                      {allowedToRespond && needsAttention && (
                        <button
                          disabled={!keyOk || !reasonOk || serverLink.isPending}
                          onClick={() =>
                            serverLink.mutate({
                              endpointId: endpoint.endpoint_id,
                              disconnected: !endpoint.server_link_disconnected,
                              requestedBy: role,
                              reason,
                              responseKey,
                            })
                          }
                          className="mt-3 w-full rounded-md border border-destructive px-3 py-2 text-[12px] text-destructive disabled:border-chip disabled:text-muted-foreground"
                        >
                          {endpoint.server_link_disconnected ? "Restore server link" : "Cut server link"}
                        </button>
                      )}
                      {allowedToRespond && (
                        <>
                          <button
                            disabled={
                              !keyOk ||
                              !reasonOk ||
                              !!actionPending ||
                              command.isPending ||
                              endpoint.status !== "active" ||
                              !responseCapable
                            }
                            onClick={() => requestAction(endpoint, endpoint.quarantined ? "restore" : "quarantine")}
                            className="mt-4 w-full rounded-md bg-foreground px-3 py-2 text-[12px] text-primary-foreground disabled:bg-chip disabled:text-muted-foreground"
                          >
                            {!responseCapable
                              ? "Cannot quarantine: heartbeat-only agent"
                              : actionPending
                                ? "Waiting for the endpoint to confirm"
                                : endpoint.quarantined
                                  ? "Restore protected ports"
                                  : "Quarantine protected ports"}
                          </button>
                          {responseCapable && blockedReason && (
                            <p className="mt-1.5 text-[11px] text-muted-foreground">{blockedReason}</p>
                          )}
                          {!responseCapable && (
                            <p className="mt-1.5 text-[11px] text-muted-foreground">
                              Only the Sysmon forwarder agent can apply quarantine.
                            </p>
                          )}
                        </>
                      )}
                    </div>
                  );
                })}
            </div>
          )}
        </Panel>

        <div className="grid gap-6 xl:grid-cols-2">
          <Panel title="Recent events">
            <div className="max-h-[420px] overflow-y-auto">
              {events.length === 0 && <p className="p-5 text-sm text-muted-foreground">No events received yet.</p>}
              {events.map((event) => (
                <div key={`${event.source_node}-${event.event_id}`} className="border-b border-hairline px-5 py-3 text-[12px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className={
                        event.event_type === "malware_detected"
                          ? isSimulatedDetection(event)
                            ? "font-semibold text-warning"
                            : "font-semibold text-destructive"
                          : event.blocked
                            ? "text-success"
                            : "text-foreground"
                      }
                    >
                      {eventLabel(event)}
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {new Date(event.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="mt-1 text-muted-foreground">
                    <span className="text-foreground">{event.source_node}</span> · {eventEvidence(event)}
                  </p>
                </div>
              ))}
            </div>
          </Panel>
          <Panel title="Observed connections">
            {observedEdges.length === 0 ? (
              <EmptyState title="No connections observed yet.">
                Agents that report network activity (the Sysmon forwarder or the Defender polling agent) add the connections they
                see here. Heartbeat-only agents do not.
              </EmptyState>
            ) : (
              <div className="chart-frame">
                <MiniMap nodes={observedNodes} edges={observedEdges} height={380} layout="circular" />
              </div>
            )}
          </Panel>
        </div>
      </div>
    </Shell>
  );
}
