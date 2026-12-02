import { createFileRoute, Link } from "@tanstack/react-router";
import { Fragment, useEffect, useState } from "react";
import {
  EmptyState,
  Headline,
  Locked,
  Metric,
  PageHeader,
  Panel,
  Picker,
  Shell,
  SourceBadge,
  topologyLabel,
} from "@/components/soc/Shell";
import {
  useCostModel,
  usePatchOptimize,
  usePatchResults,
  useRealityPatchRoi,
  useStatus,
  useTopologies,
  useUpdateCostModel,
} from "@/hooks/use-api";
import type { CostModel, PatchRow, TransitionEngine } from "@/lib/api";
import { can, useRole } from "@/lib/rbac";
import { percent, pp } from "@/lib/format";

export const Route = createFileRoute("/patches")({
  head: () => ({
    meta: [
      { title: "Patch priorities — DefendNet" },
      {
        name: "description",
        content: "Every candidate patch ranked by how many simulated attacks it blocks, next to its CVSS rank and effort.",
      },
    ],
  }),
  component: Patches,
});

type SortKey = "simulation" | "roi" | "cvss";

const SORTS: Record<SortKey, { label: string; compare: (a: PatchRow, b: PatchRow) => number }> = {
  simulation: { label: "Simulated impact", compare: (a, b) => (a.simulation_rank ?? 999) - (b.simulation_rank ?? 999) },
  roi: { label: "Impact per effort hour", compare: (a, b) => (b.roi_score ?? 0) - (a.roi_score ?? 0) },
  cvss: { label: "CVSS (industry default)", compare: (a, b) => (a.cvss_rank ?? 999) - (b.cvss_rank ?? 999) },
};

function Patches() {
  const { role } = useRole();
  const canRun = can.runSimulation(role);
  const canEditCost = can.editCostModel(role);
  const [topology, setTopology] = useState("enterprise_20n");
  const [engine, setEngine] = useState<TransitionEngine>("rule_based");
  const [sort, setSort] = useState<SortKey>("simulation");
  const [open, setOpen] = useState<string | null>(null);
  const [modal, setModal] = useState(false);

  const topologies = useTopologies();
  const status = useStatus(topology);
  const gnnAvailable = Boolean(status.data?.transition_engines?.gnn?.checkpoint_present ?? status.data?.gnn_model);
  const patchesQuery = usePatchResults(topology, engine);
  const optimize = usePatchOptimize();
  const liveRoi = useRealityPatchRoi();

  const rows = patchesQuery.data?.results ?? [];
  const sorted = [...rows].sort(SORTS[sort].compare);
  const simFirst = rows.find((r) => r.simulation_rank === 1);
  const cvssFirst = rows.find((r) => r.cvss_rank === 1);
  const baseline = patchesQuery.data?.baseline_success_rate;
  const quickWins = rows.filter((r) => (r.effort_hours ?? 99) <= 3 && (r.simulation_impact ?? 0) > 0).length;
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topology]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          title="Patch priorities"
          description="Each candidate patch is applied on its own in the digital twin, and the attacks are re-run. The ranking is by how many simulated attacks it blocks, not by CVSS."
          actions={
            <>
              <div className="w-56">
                <Picker label="Network" value={topology} onChange={setTopology} options={topologyOptions} />
              </div>
              <div className="w-56">
                <Picker<TransitionEngine>
                  label="World model"
                  value={engine}
                  onChange={setEngine}
                  options={[
                    { value: "rule_based", label: "Rule-based" },
                    { value: "gnn", label: gnnAvailable ? "Learned GNN" : "Learned GNN (missing)", disabled: !gnnAvailable },
                  ]}
                />
              </div>
            </>
          }
        />

        {(patchesQuery.error || optimize.error) && (
          <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            {patchesQuery.error?.message || optimize.error?.message}
          </div>
        )}

        {patchesQuery.isLoading ? (
          <Panel title="Ranking patches">
            <p className="p-5 text-sm text-muted-foreground">
              Re-running the simulated attacks once per candidate patch… the first ranking for a network can take up to a minute.
            </p>
          </Panel>
        ) : rows.length === 0 ? (
          <Panel title="No candidate patches">
            <EmptyState title="This network has no tagged CVEs.">Pick another network.</EmptyState>
          </Panel>
        ) : (
          <>
            {simFirst && cvssFirst && (
              <Headline>
                {simFirst.cve_id === cvssFirst.cve_id && simFirst.node_id === cvssFirst.node_id ? (
                  <>
                    Here the simulation and CVSS agree: patch <b className="font-mono">{simFirst.cve_id}</b> on{" "}
                    <b>{simFirst.node_id}</b> first. It blocks <b>{pp(simFirst)}</b> of attack success on its own.
                  </>
                ) : (
                  <>
                    Patch <b className="font-mono">{simFirst.cve_id}</b> on <b>{simFirst.node_id}</b> first: it blocks{" "}
                    <b>{pp(simFirst)}</b> of attack success on its own, although CVSS ranks it only #{simFirst.cvss_rank}. The
                    highest-CVSS patch (<span className="font-mono">{cvssFirst.cve_id}</span> on {cvssFirst.node_id}) blocks{" "}
                    {pp(cvssFirst)}.
                  </>
                )}
              </Headline>
            )}

            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <Metric label="Candidate patches" value={String(rows.length)} sub="every tagged (asset, CVE) pair" />
              <Metric
                label="Attack success today"
                value={baseline != null ? percent(baseline) : "—"}
                sub="before any patch, simulated"
                tone="destructive"
              />
              <Metric label="Best single patch" value={simFirst ? pp(simFirst) : "—"} sub="reduction on its own" tone="success" />
              <Metric label="Quick wins" value={String(quickWins)} sub="≤ 3 h effort and some impact" tone="primary" />
            </div>

            <Panel
              title="All candidate patches"
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <label className="text-[12px] text-muted-foreground">
                    Sort by{" "}
                    <select
                      value={sort}
                      onChange={(event) => setSort(event.target.value as SortKey)}
                      className="ml-1 rounded-md border border-hairline bg-card px-2 py-1 text-[12px] text-foreground"
                    >
                      {(Object.keys(SORTS) as SortKey[]).map((key) => (
                        <option key={key} value={key}>
                          {SORTS[key].label}
                        </option>
                      ))}
                    </select>
                  </label>
                  {canRun && (
                    <button
                      disabled={optimize.isPending}
                      onClick={() => optimize.mutate({ topology, engine })}
                      className="rounded-md bg-primary px-3 py-1.5 text-[12px] font-semibold text-primary-foreground disabled:bg-chip disabled:text-muted-foreground"
                    >
                      {optimize.isPending ? "Re-running…" : "Re-run ranking"}
                    </button>
                  )}
                  {canEditCost && (
                    <button
                      onClick={() => setModal(true)}
                      className="rounded-md border border-hairline bg-card px-3 py-1.5 text-[12px] font-semibold hover:bg-pearl"
                    >
                      Effort model
                    </button>
                  )}
                </div>
              }
            >
              <p className="border-b border-hairline px-5 py-2 text-[11px] text-muted-foreground">
                “Blocks” is the drop in simulated attack success when only that patch is applied. Effects overlap, so two patches
                together usually block less than the sum. Click a row for details.
              </p>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-[13px]">
                  <thead className="bg-pearl text-left text-[12px] text-muted-foreground">
                    <tr>
                      <th className="px-4 py-2.5 font-normal">Simulation rank</th>
                      <th className="px-4 py-2.5 font-normal">CVSS rank</th>
                      <th className="px-4 py-2.5 font-normal">Asset</th>
                      <th className="px-4 py-2.5 font-normal">CVE</th>
                      <th className="px-4 py-2.5 text-right font-normal">CVSS</th>
                      <th className="px-4 py-2.5 text-right font-normal">Blocks (alone)</th>
                      <th className="px-4 py-2.5 text-right font-normal">Effort</th>
                      <th className="px-4 py-2.5 text-right font-normal">Per hour</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {sorted.map((p) => {
                      const key = `${p.node_id}|${p.cve_id}`;
                      const promoted = (p.cvss_rank ?? 0) - (p.simulation_rank ?? 0);
                      return (
                        <Fragment key={key}>
                          <tr
                            onClick={() => setOpen(open === key ? null : key)}
                            className={`cursor-pointer transition-colors hover:bg-pearl ${open === key ? "bg-pearl" : ""}`}
                          >
                            <td className="px-4 py-3 font-semibold tabular">#{p.simulation_rank ?? "?"}</td>
                            <td className="px-4 py-3 tabular">
                              #{p.cvss_rank ?? "?"}
                              {promoted >= 3 && (
                                <span className="ml-2 rounded-full bg-success/10 px-2 py-0.5 text-[11px] text-success">
                                  ↑{promoted} vs CVSS
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-3">
                              {p.node_id}
                              {p.is_critical_asset && <span className="ml-2 text-[11px] text-primary">crown jewel</span>}
                            </td>
                            <td className="px-4 py-3 font-mono text-[12px]">{p.cve_id}</td>
                            <td className="px-4 py-3 text-right tabular">{p.cvss_score.toFixed(1)}</td>
                            <td className="px-4 py-3 text-right font-semibold tabular">{pp(p)}</td>
                            <td className="px-4 py-3 text-right tabular">{p.effort_hours != null ? `${p.effort_hours} h` : "—"}</td>
                            <td className="px-4 py-3 text-right tabular">{p.roi_score ?? "—"}</td>
                          </tr>
                          {open === key && (
                            <tr>
                              <td colSpan={8} className="bg-card px-5 pb-5 pt-1">
                                <div className="rounded-lg bg-pearl p-5 text-[13px]">
                                  <p className="eyebrow">Why it ranks #{p.simulation_rank}</p>
                                  <ul className="mt-3 space-y-2">
                                    <li>
                                      Applied alone, it lowers simulated attack success by <b>{pp(p)}</b>
                                      {baseline != null ? ` (from ${percent(baseline)})` : ""}.
                                    </li>
                                    <li>
                                      CVSS {p.cvss_score.toFixed(1)} ({p.cvss_severity ?? "unknown severity"}) puts it at #{p.cvss_rank} of{" "}
                                      {rows.length} by CVSS alone.
                                    </li>
                                    <li>
                                      {p.node_type ?? "Asset"}
                                      {p.is_critical_asset ? ", a crown-jewel asset" : ""}. Estimated effort{" "}
                                      {p.effort_hours != null ? `${p.effort_hours} h` : "unknown"}.
                                    </li>
                                    {p.rationale_hint && <li>{p.rationale_hint}</li>}
                                  </ul>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Panel>
            <p className="text-[12px] text-muted-foreground">
              How well does this ranking do against CVSS on held-out attacks? See the{" "}
              <Link to="/benchmark" className="font-semibold text-primary hover:underline">
                benchmark
              </Link>
              .
            </p>
          </>
        )}

        <Panel title="Live scanner-based priorities" action={<SourceBadge source="live" />}>
          {liveRoi.error ? (
            <p className="p-5 text-sm text-destructive">{liveRoi.error.message}</p>
          ) : !liveRoi.data?.ready ? (
            <EmptyState title="Not available yet.">
              Needs scanner findings with fix information for your live endpoints ({liveRoi.data?.readiness.findings ?? 0} imported)
              and observed connections ({liveRoi.data?.readiness.relationships ?? 0}). Until then, use the simulated ranking above.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-[13px]">
                <thead className="bg-pearl text-left text-[12px] text-muted-foreground">
                  <tr>
                    <th className="px-4 py-2.5 font-normal">Asset</th>
                    <th className="px-4 py-2.5 font-normal">Finding</th>
                    <th className="px-4 py-2.5 text-right font-normal">CVSS</th>
                    <th className="px-4 py-2.5 font-normal">Fix</th>
                    <th className="px-4 py-2.5 text-right font-normal">Effort</th>
                    <th className="px-4 py-2.5 text-right font-normal">Priority score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {liveRoi.data.results.map((r: any) => (
                    <tr key={`${r.node_id}-${r.cve_id}`}>
                      <td className="px-4 py-3">{r.hostname}</td>
                      <td className="px-4 py-3">
                        <b>{r.cve_id}</b>
                        <span className="block text-[11px] text-muted-foreground">{r.source}</span>
                      </td>
                      <td className="px-4 py-3 text-right">{Number(r.cvss_score).toFixed(1)}</td>
                      <td className="px-4 py-3">{r.fix_available ? "Available" : "Validate"}</td>
                      <td className="px-4 py-3 text-right">{r.effort_hours} h</td>
                      <td className="px-4 py-3 text-right font-semibold">{r.roi_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="border-t border-hairline px-5 py-2 text-[11px] text-muted-foreground">
                Heuristic priority from scanner severity, criticality, fix availability and effort. It is not a simulation result.
              </p>
            </div>
          )}
        </Panel>
      </div>

      {modal && canEditCost && <EffortModelDialog onClose={() => setModal(false)} />}
    </Shell>
  );
}

function EffortModelDialog({ onClose }: { onClose: () => void }) {
  const costModel = useCostModel();
  const update = useUpdateCostModel();
  const [responseKey, setResponseKey] = useState("");
  const [model, setModel] = useState<Pick<CostModel, "node_type_effort_hours" | "critical_asset_multiplier"> | null>(null);
  useEffect(() => {
    if (costModel.data?.model && !model)
      setModel({
        node_type_effort_hours: costModel.data.model.node_type_effort_hours,
        critical_asset_multiplier: costModel.data.model.critical_asset_multiplier,
      });
  }, [costModel.data, model]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-6"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div role="dialog" aria-label="Effort model" className="w-full max-w-md rounded-xl bg-card p-6 shadow-xl">
        <h3 className="font-display text-[19px] font-semibold">Effort model</h3>
        <p className="mt-1 text-[13px] text-muted-foreground">
          Estimated hours to patch each asset type. Used for the “per hour” column. Security Architect key required.
        </p>
        {!model ? (
          <p className="mt-5 text-sm text-muted-foreground">Loading…</p>
        ) : (
          <div className="mt-5 grid grid-cols-2 gap-3">
            {Object.entries(model.node_type_effort_hours).map(([key, value]) => (
              <label key={key} className="block text-[12px] text-muted-foreground">
                {key} (h)
                <input
                  type="number"
                  min={0.1}
                  step={0.1}
                  value={value}
                  onChange={(e) =>
                    setModel({ ...model, node_type_effort_hours: { ...model.node_type_effort_hours, [key]: Number(e.target.value) } })
                  }
                  className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
                />
              </label>
            ))}
            <label className="col-span-2 block text-[12px] text-muted-foreground">
              Crown-jewel multiplier
              <input
                type="number"
                min={0.1}
                max={10}
                step={0.1}
                value={model.critical_asset_multiplier}
                onChange={(e) => setModel({ ...model, critical_asset_multiplier: Number(e.target.value) })}
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              />
            </label>
            <label className="col-span-2 block text-[12px] text-muted-foreground">
              Security Architect API key
              <input
                type="password"
                autoComplete="off"
                value={responseKey}
                onChange={(e) => setResponseKey(e.target.value)}
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              />
            </label>
          </div>
        )}
        {update.error && <p className="mt-3 text-[12px] text-destructive">{update.error.message}</p>}
        <div className="mt-6 flex justify-end gap-3">
          <button onClick={onClose} className="rounded-md px-4 py-2 text-[13px] text-secondary-foreground hover:bg-pearl">
            Cancel
          </button>
          <button
            disabled={!model || !responseKey.trim() || update.isPending}
            onClick={() => model && update.mutate({ model, responseKey }, { onSuccess: onClose })}
            className="rounded-md bg-primary px-4 py-2 text-[13px] font-semibold text-primary-foreground disabled:bg-chip disabled:text-muted-foreground"
          >
            {update.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </div>
  );
}
