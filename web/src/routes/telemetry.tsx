import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import {
  buttonQuiet,
  EmptyState,
  Facts,
  Headline,
  Locked,
  PageHeader,
  Panel,
  Shell,
} from "@/components/soc/Shell";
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
        content:
          "Laptops running a DefendNet agent, their detections, and authenticated response actions.",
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
  if (threat && path) return `${threat}, ${path}`;
  return threat ?? path ?? `${event.source_node} to ${event.target_node}`;
}

function eventLabel(event: TelemetryEvent) {
  if (event.event_type === "malware_detected") {
    return isSimulatedDetection(event) ? "Demo detection (harmless)" : "Defender detection";
  }
  const text = event.event_type.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function ageLabel(seconds: number | null | undefined) {
  if (seconds == null) return "never";
  if (seconds < 60) return `${Math.round(seconds)} s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  return `${Math.round(seconds / 3600)} h ago`;
}

function agentKind(endpoint: EndpointAgent) {
  const mode = endpoint.metadata["telemetry_mode"];
  if (mode === "sysmon_forwarder") return "Sysmon forwarder";
  if (mode === "defender_polling") return "Defender agent";
  if (mode === "heartbeat_only") return "Heartbeat only";
  return "Agent";
}

function statusOf(endpoint: EndpointAgent): { label: string; dot: string; text: string } {
  if (endpoint.quarantined) return { label: "Quarantined", dot: "bg-defend", text: "text-defend" };
  if (endpoint.security_state === "compromised" || endpoint.security_state === "affected")
    return { label: "Detection", dot: "bg-attack", text: "text-attack" };
  if (ATTENTION_STATES.includes(endpoint.security_state ?? ""))
    return { label: "Needs attention", dot: "bg-attention", text: "text-attention" };
  if (endpoint.status === "active")
    return { label: "Reporting", dot: "bg-live", text: "text-live" };
  return { label: "Offline", dot: "bg-muted-foreground", text: "text-muted-foreground" };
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
  const events = (eventQuery.data?.events ?? []).filter((event) =>
    registeredEndpointIds.has(event.source_node),
  );
  const detections = events.filter((event) => event.event_type === "malware_detected");
  const demoDetections = detections.filter(isSimulatedDetection).length;
  const defenderDetections = detections.length - demoDetections;
  const quarantinedCount = endpoints.filter((endpoint) => endpoint.quarantined).length;
  const attention = endpoints.filter((endpoint) =>
    ATTENTION_STATES.includes(endpoint.security_state ?? "healthy"),
  );
  const activeCount = endpoints.filter((endpoint) => endpoint.status === "active").length;
  const loadError = endpointQuery.error || eventQuery.error;
  const reasonOk = reason.trim().length >= 3;
  const keyOk = responseKey.trim().length > 0;
  const actionError = command.error || resolveIncident.error || serverLink.error;
  const observedNodes = observed.data?.nodes ?? [];
  const observedEdges = observed.data?.edges ?? [];
  const sorted = [...endpoints].sort(
    (a, b) =>
      Number(ATTENTION_STATES.includes(b.security_state ?? "")) -
      Number(ATTENTION_STATES.includes(a.security_state ?? "")),
  );

  const requestAction = (endpoint: EndpointAgent, action: "quarantine" | "restore") => {
    const verb =
      action === "quarantine" ? "block the protected ports on" : "reopen the protected ports on";
    if (
      !window.confirm(
        `Send a ${action} command to ${endpoint.hostname}? This will ${verb} the laptop.`,
      )
    )
      return;
    command.mutate({
      endpointId: endpoint.endpoint_id,
      action,
      reason,
      requestedBy: role,
      responseKey,
    });
  };

  return (
    <Shell>
      <div className="space-y-8">
        <PageHeader
          source="live"
          sourceDetail={live ? "Live data, refreshed every 3 seconds" : "Live updates paused"}
          title="Endpoints"
          description="Laptops running a DefendNet agent, what they detected, and the response actions you can take on them."
          actions={
            <button onClick={() => setLive((current) => !current)} className={buttonQuiet}>
              {live ? "Pause updates" : "Resume updates"}
            </button>
          }
        />

        {(loadError || actionError) && (
          <p role="alert" className="border-l-[3px] border-attack pl-4 text-attack">
            {loadError
              ? `Live data unavailable: ${loadError.message}`
              : `Action failed: ${actionError?.message}`}
          </p>
        )}

        {endpoints.length > 0 && (
          <Headline tone={attention.length ? "destructive" : "primary"}>
            {attention.length
              ? `${attention.length} of ${endpoints.length} laptops need attention: ${attention.map((e) => e.hostname).join(", ")}.`
              : `All ${endpoints.length} laptops are healthy; ${activeCount} reported in the last 30 seconds.`}
          </Headline>
        )}

        {endpoints.length > 0 && (
          <Facts
            items={[
              {
                label: "Laptops",
                value: String(endpoints.length),
                note: `${activeCount} reporting now`,
                tone: activeCount ? "live" : "plain",
              },
              {
                label: "Need attention",
                value: String(attention.length),
                tone: attention.length ? "attention" : "plain",
              },
              {
                label: "Detections",
                value: String(detections.length),
                note: `${defenderDetections} from Defender, ${demoDetections} harmless demo`,
                tone: defenderDetections ? "attack" : "plain",
              },
              {
                label: "Quarantined",
                value: String(quarantinedCount),
                note: "confirmed by the laptop",
                tone: quarantinedCount ? "defend" : "plain",
              },
            ]}
          />
        )}

        <Panel title="Laptops">
          {allowedToRespond ? (
            <div className="grid gap-4 border-b border-hairline bg-pearl px-5 py-4 md:grid-cols-2">
              <label className="text-[13px] text-muted-foreground">
                Response key
                <input
                  type="password"
                  autoComplete="off"
                  value={responseKey}
                  onChange={(event) => setResponseKey(event.target.value)}
                  placeholder="Architect or analyst key"
                  className="mt-1 block w-full rounded-md border border-border bg-card px-3 py-2 text-[14px] text-foreground"
                />
                <span className="mt-1 block text-[12px]">
                  Needed for every action. The server decides your role from this key.
                </span>
              </label>
              <label className="text-[13px] text-muted-foreground">
                Reason, saved in the audit log
                <input
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder="For example: Defender flagged a trojan on this laptop"
                  className="mt-1 block w-full rounded-md border border-border bg-card px-3 py-2 text-[14px] text-foreground"
                />
              </label>
            </div>
          ) : (
            <div className="border-b border-hairline px-5 py-4">
              <Locked>
                Response actions are available to the SOC Analyst and Security Architect roles.
              </Locked>
            </div>
          )}

          {endpoints.length === 0 ? (
            <EmptyState title="No laptop has connected to this server yet.">
              For a harmless demo detection, run DefendNet-Judges-Virus-Demo.zip (Windows) or
              DefendNet-Mac-Judges-Demo.zip (Mac) from tools\endpoint_heartbeat\dist. To demonstrate
              quarantine, install the Sysmon forwarder bundle on a Windows laptop.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-hairline">
              {sorted.map((endpoint) => {
                const status = statusOf(endpoint);
                const actionPending =
                  endpoint.latest_command &&
                  ["pending", "delivered"].includes(endpoint.latest_command.status);
                // Same rule as the server: agents that report response_capable=false cannot be quarantined.
                const responseCapable = endpoint.metadata["response_capable"] !== false;
                const needsAttention = ATTENTION_STATES.includes(endpoint.security_state ?? "");
                const canAct = allowedToRespond && keyOk && reasonOk;
                return (
                  <li key={endpoint.endpoint_id} className="px-5 py-4">
                    <div className="grid items-start gap-x-6 gap-y-2 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
                      <div className="min-w-0">
                        <p className="flex items-center gap-2 text-[15px] font-medium">
                          <i
                            className={`inline-block h-2 w-2 shrink-0 rounded-full ${status.dot}`}
                            aria-hidden="true"
                          />
                          <span className="truncate">{endpoint.hostname}</span>
                        </p>
                        <p className={`mt-0.5 pl-4 text-[13px] ${status.text}`}>{status.label}</p>
                      </div>
                      <div className="text-[13px] text-muted-foreground">
                        <p className="text-foreground">{agentKind(endpoint)}</p>
                        <p>{endpoint.platform || "Unknown platform"}</p>
                      </div>
                      <div className="text-[13px] text-muted-foreground">
                        <p>Last seen {ageLabel(endpoint.seconds_since_last_seen)}</p>
                        <p>
                          {endpoint.threat_count} detection{endpoint.threat_count === 1 ? "" : "s"}
                          {endpoint.ip_address ? `, ${endpoint.ip_address}` : ""}
                        </p>
                      </div>
                      {allowedToRespond && (
                        <div className="flex flex-wrap gap-2 md:justify-end">
                          {needsAttention && (
                            <button
                              disabled={!canAct || serverLink.isPending}
                              onClick={() =>
                                serverLink.mutate({
                                  endpointId: endpoint.endpoint_id,
                                  disconnected: !endpoint.server_link_disconnected,
                                  requestedBy: role,
                                  reason,
                                  responseKey,
                                })
                              }
                              className={buttonQuiet}
                            >
                              {endpoint.server_link_disconnected
                                ? "Reconnect to server"
                                : "Disconnect from server"}
                            </button>
                          )}
                          {responseCapable ? (
                            <button
                              disabled={
                                !canAct ||
                                !!actionPending ||
                                command.isPending ||
                                endpoint.status !== "active"
                              }
                              onClick={() =>
                                requestAction(
                                  endpoint,
                                  endpoint.quarantined ? "restore" : "quarantine",
                                )
                              }
                              className={buttonQuiet}
                            >
                              {actionPending
                                ? "Waiting for the laptop"
                                : endpoint.quarantined
                                  ? "Lift quarantine"
                                  : "Quarantine"}
                            </button>
                          ) : (
                            <span className="py-2 text-[13px] text-muted-foreground">
                              Heartbeat only, can't quarantine
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                    {endpoint.latest_incident && (
                      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-l-[3px] border-attack pl-4 text-[13px]">
                        <p>
                          <span className="font-medium text-attack">
                            {endpoint.latest_incident.source === "simulated"
                              ? "Harmless demo detection"
                              : "Microsoft Defender detection"}
                          </span>
                          <span className="text-muted-foreground">
                            : {endpoint.latest_incident.summary}
                          </span>
                        </p>
                        {allowedToRespond && (
                          <button
                            disabled={!canAct || resolveIncident.isPending}
                            onClick={() =>
                              resolveIncident.mutate({
                                incidentId: endpoint.latest_incident!.incident_id,
                                resolvedBy: role,
                                reason,
                                responseKey,
                              })
                            }
                            className={buttonQuiet}
                          >
                            Mark resolved
                          </button>
                        )}
                      </div>
                    )}
                    {endpoint.latest_command && (
                      <p className="mt-2 text-[13px] text-muted-foreground">
                        Last command: {endpoint.latest_command.action},{" "}
                        {endpoint.latest_command.status}
                        {endpoint.latest_command.error_message
                          ? ` (${endpoint.latest_command.error_message})`
                          : ""}
                      </p>
                    )}
                    {endpoint.last_error && (
                      <p className="mt-2 text-[13px] text-attack">
                        Agent error: {endpoint.last_error}
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
          {allowedToRespond && endpoints.length > 0 && (!keyOk || !reasonOk) && (
            <p className="border-t border-hairline px-5 py-2.5 text-[13px] text-muted-foreground">
              Enter the response key and a reason above to enable the actions.
            </p>
          )}
        </Panel>

        <div className="grid gap-8 xl:grid-cols-2">
          <Panel title="Recent events">
            <div className="max-h-[440px] overflow-y-auto">
              {events.length === 0 && (
                <p className="px-5 py-6 text-muted-foreground">No events received yet.</p>
              )}
              <ul className="divide-y divide-hairline">
                {events.map((event) => {
                  const detection = event.event_type === "malware_detected";
                  return (
                    <li
                      key={`${event.source_node}-${event.event_id}`}
                      className="px-5 py-3 text-[13px]"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span
                          className={
                            detection && !isSimulatedDetection(event)
                              ? "font-medium text-attack"
                              : "font-medium"
                          }
                        >
                          {eventLabel(event)}
                        </span>
                        <time className="text-[12px] text-muted-foreground">
                          {new Date(event.timestamp).toLocaleString()}
                        </time>
                      </div>
                      <p className="mt-0.5 text-muted-foreground">
                        {event.source_node}: {eventEvidence(event)}
                      </p>
                    </li>
                  );
                })}
              </ul>
            </div>
          </Panel>
          <Panel title="Connections the agents have seen">
            {observedEdges.length === 0 ? (
              <EmptyState title="No connections observed yet.">
                The Sysmon forwarder and the Defender agent report the network connections they see.
                Heartbeat-only agents do not.
              </EmptyState>
            ) : (
              <MiniMap nodes={observedNodes} edges={observedEdges} height={380} layout="circular" />
            )}
          </Panel>
        </div>
      </div>
    </Shell>
  );
}
