import { createFileRoute, Link } from "@tanstack/react-router";
import { Fragment, useEffect, useState } from "react";
import { Crosshair, Layers, Timer, Wrench } from "lucide-react";
import {
  buttonPrimary,
  buttonQuiet,
  EmptyState,
  PageHeader,
  Picker,
  Shell,
  SourceBadge,
  topologyLabel,
} from "@/components/soc/Shell";
import { ChartCard, Scatter, StatTile, StepCurves } from "@/components/soc/Charts";
import { CvssBadge } from "@/components/soc/NetworkFlow";
import { PatchLadder } from "@/components/soc/Visuals";
import {
  useCostModel,
  usePatchOptimize,
  usePatchResults,
  usePatchWhatIf,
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
        content:
          "Every candidate patch ranked by how many simulated attacks it blocks, against effort and CVSS.",
      },
    ],
  }),
  component: Patches,
});

type SortKey = "simulation" | "roi" | "cvss";
const SORTS: Record<SortKey, { label: string; compare: (a: PatchRow, b: PatchRow) => number }> = {
  simulation: {
    label: "Simulated impact",
    compare: (a, b) => (a.simulation_rank ?? 999) - (b.simulation_rank ?? 999),
  },
  roi: {
    label: "Points per effort hour",
    compare: (a, b) => (b.roi_score ?? 0) - (a.roi_score ?? 0),
  },
  cvss: {
    label: "CVSS (industry default)",
    compare: (a, b) => (a.cvss_rank ?? 999) - (b.cvss_rank ?? 999),
  },
};

const points = (r: PatchRow) => r.risk_reduction_pp ?? (r.simulation_impact ?? 0) * 100;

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
  const gnnAvailable = Boolean(
    status.data?.transition_engines?.gnn?.checkpoint_present ?? status.data?.gnn_model,
  );
  const patchesQuery = usePatchResults(topology, engine);
  const whatIf = usePatchWhatIf(topology, engine);
  const optimize = usePatchOptimize();
  const liveRoi = useRealityPatchRoi();

  const rows = patchesQuery.data?.results ?? [];
  const sorted = [...rows].sort(SORTS[sort].compare);
  const simFirst = rows.find((r) => r.simulation_rank === 1);
  const cvssFirst = rows.find((r) => r.cvss_rank === 1);
  const baseline = patchesQuery.data?.baseline_success_rate;
  const effortSorted = [...rows].map((r) => r.effort_hours ?? 0).sort((a, b) => a - b);
  const medianEffort = effortSorted[Math.floor(effortSorted.length / 2)] ?? 0;
  const quickWins = rows.filter(
    (r) => (r.effort_hours ?? 99) <= medianEffort && points(r) > 0,
  ).length;

  const simCurve = whatIf.data?.curves.simulation ?? [];
  const cvssCurve = whatIf.data?.curves.cvss ?? [];
  const at = (curve: { k: number; success_rate: number }[], k: number) =>
    curve.find((p) => p.k === k)?.success_rate;
  const floor = Math.min(
    ...simCurve.map((p) => p.success_rate),
    ...cvssCurve.map((p) => p.success_rate),
  );
  const firstAtFloor = (curve: { k: number; success_rate: number }[]) =>
    curve.find((p) => p.success_rate <= floor + 1e-9)?.k;
  const simNeeds = firstAtFloor(simCurve);
  const cvssNeeds = firstAtFloor(cvssCurve);
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topology]: true }).map(
    (key) => ({ value: key, label: topologyLabel(key) }),
  );

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          sourceDetail={`Simulated on the ${topologyLabel(topology).toLowerCase()} network`}
          title="Patch priorities"
          description="Every candidate patch is applied in the digital twin and the attacks are run again. Patches are ordered by how much attack success they remove, not by CVSS."
          actions={
            <>
              <div className="w-56">
                <Picker
                  label="Network"
                  value={topology}
                  onChange={setTopology}
                  options={topologyOptions}
                />
              </div>
              <div className="w-48">
                <Picker<TransitionEngine>
                  label="World model"
                  value={engine}
                  onChange={setEngine}
                  options={[
                    { value: "rule_based", label: "Rule-based" },
                    {
                      value: "gnn",
                      label: gnnAvailable ? "Learned GNN" : "Learned GNN (missing)",
                      disabled: !gnnAvailable,
                    },
                  ]}
                />
              </div>
            </>
          }
        />

        {(patchesQuery.error || optimize.error) && (
          <p role="alert" className="text-attack">
            {patchesQuery.error?.message || optimize.error?.message}
          </p>
        )}

        {patchesQuery.isLoading ? (
          <section className="panel">
            <EmptyState title="Ranking patches…">
              Each candidate patch is tested against the simulated attacks. The first ranking for a
              network can take up to a minute.
            </EmptyState>
          </section>
        ) : rows.length === 0 ? (
          <section className="panel">
            <EmptyState title="This network has no tagged CVEs.">Pick another network.</EmptyState>
          </section>
        ) : (
          <>
            {/* -------------------------------------------------- tiles */}
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile
                label="Attack success now"
                value={baseline != null ? percent(baseline) : "–"}
                note="before any patch"
                icon={Crosshair}
              />
              <StatTile
                label="Best single patch"
                value={simFirst ? pp(simFirst) : "–"}
                note={
                  simFirst
                    ? `${simFirst.node_id}; CVSS would rank it ${simFirst.cvss_rank} of ${rows.length}`
                    : undefined
                }
                icon={Wrench}
              />
              <StatTile
                label="After the top 3 together"
                value={
                  at(simCurve, 3) != null ? percent(at(simCurve, 3)!) : whatIf.isLoading ? "…" : "–"
                }
                note={
                  at(cvssCurve, 3) != null
                    ? `top 3 by CVSS: ${percent(at(cvssCurve, 3)!)}`
                    : whatIf.isLoading
                      ? "measuring, up to a minute"
                      : undefined
                }
                icon={Layers}
              />
              <StatTile
                label="Patches to reach the floor"
                value={simNeeds != null ? String(simNeeds) : whatIf.isLoading ? "…" : "–"}
                note={cvssNeeds != null ? `CVSS order needs ${cvssNeeds}` : undefined}
                icon={Timer}
              />
            </div>

            {/* ------------------------------------------------ ladder */}
            <ChartCard
              title="Simulation order against CVSS order"
              subtitle="Lines join the same patch; a long drop is one CVSS would leave until late."
            >
              <PatchLadder rows={rows} top={6} />
            </ChartCard>

            {/* ------------------------------------- scatter + what-if */}
            <div className="grid gap-4 xl:grid-cols-2">
              <ChartCard
                title="Impact against effort"
                subtitle="Each dot is one patch. Top left: big effect for little work."
                table={[
                  ["Patch", "Removes (pts)", "Effort (h)"],
                  ...[...rows]
                    .sort((a, b) => points(b) - points(a))
                    .map((r) => [
                      `${r.node_id} ${r.cve_id}`,
                      points(r).toFixed(1),
                      (r.effort_hours ?? 0).toFixed(1),
                    ]),
                ]}
              >
                <Scatter
                  xLabel="Estimated effort, hours"
                  yLabel="Attack success removed, pts"
                  xUnit="h"
                  quadrantLabel="Quick wins"
                  points={rows.map((r) => ({
                    id: `${r.node_id}|${r.cve_id}`,
                    x: r.effort_hours ?? 0,
                    y: points(r),
                    label: r.node_id,
                    detail: `${r.cve_id}: removes ${pp(r)}, about ${(r.effort_hours ?? 0).toFixed(1)} h, CVSS ${r.cvss_score.toFixed(1)}`,
                    highlight: (r.simulation_rank ?? 99) <= 3,
                  }))}
                />
              </ChartCard>
              <ChartCard
                title="Attack success as patches are applied together"
                subtitle={
                  whatIf.data
                    ? `Measured: the top patches in each order applied together, ${whatIf.data.n_episodes} simulated attacks per point. Overlap between patches is included.`
                    : "Measured by applying the top patches together and running the attacks again."
                }
                table={
                  whatIf.data
                    ? [
                        ["Patches applied", "Simulation order", "CVSS order"],
                        ...simCurve.map((p) => [
                          String(p.k),
                          percent(p.success_rate),
                          at(cvssCurve, p.k) != null ? percent(at(cvssCurve, p.k)!) : "–",
                        ]),
                      ]
                    : undefined
                }
              >
                {whatIf.isLoading ? (
                  <p className="text-[13px] text-muted-foreground">
                    Running the attacks with patches applied together. This takes up to a minute the
                    first time.
                  </p>
                ) : whatIf.error ? (
                  <p className="text-[13px] text-attack">{whatIf.error.message}</p>
                ) : (
                  <>
                    {simNeeds != null && cvssNeeds != null && (
                      <p className="mb-3 text-[15px]">
                        {simNeeds < cvssNeeds
                          ? `In simulation order, attack success bottoms out after ${simNeeds} patch${simNeeds === 1 ? "" : "es"}; in CVSS order it takes ${cvssNeeds}.`
                          : simNeeds === cvssNeeds
                            ? `Both orders bottom out after ${simNeeds} patches on this network.`
                            : `Here CVSS order bottoms out first, after ${cvssNeeds} patches.`}
                      </p>
                    )}
                    <StepCurves
                      xLabel="Number of patches applied"
                      curves={[
                        {
                          name: "Simulation order",
                          color: "var(--chart-1)",
                          points: simCurve.map((p) => ({ k: p.k, value: p.success_rate })),
                        },
                        {
                          name: "CVSS order",
                          color: "var(--chart-neutral)",
                          points: cvssCurve.map((p) => ({ k: p.k, value: p.success_rate })),
                        },
                      ]}
                    />
                  </>
                )}
              </ChartCard>
            </div>

            {/* ------------------------------------------------ table */}
            <section className="panel overflow-hidden">
              <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3">
                <div>
                  <h2 className="text-[15px] font-semibold">All candidate patches</h2>
                  <p className="text-[13px] text-muted-foreground">
                    “Removes” is the effect of that patch alone. Select a row for details.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="text-[13px] text-muted-foreground">
                    Sort by{" "}
                    <select
                      value={sort}
                      onChange={(e) => setSort(e.target.value as SortKey)}
                      className="ml-1 rounded-md border border-input bg-card px-2 py-1.5 text-[13px] text-foreground"
                    >
                      {(Object.keys(SORTS) as SortKey[]).map((k) => (
                        <option key={k} value={k}>
                          {SORTS[k].label}
                        </option>
                      ))}
                    </select>
                  </label>
                  {canRun && (
                    <button
                      disabled={optimize.isPending}
                      onClick={() => optimize.mutate({ topology, engine })}
                      className={buttonQuiet}
                    >
                      {optimize.isPending ? "Ranking again…" : "Rank again"}
                    </button>
                  )}
                  {canEditCost && (
                    <button onClick={() => setModal(true)} className={buttonQuiet}>
                      Edit effort estimates
                    </button>
                  )}
                </div>
              </header>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-[14px]">
                  <thead className="border-b border-hairline text-left">
                    <tr>
                      <th className="px-4 py-2.5">Simulation order</th>
                      <th className="px-4 py-2.5">CVSS order</th>
                      <th className="px-4 py-2.5">Asset</th>
                      <th className="px-4 py-2.5">CVE</th>
                      <th className="px-4 py-2.5 text-right">CVSS</th>
                      <th className="px-4 py-2.5">Removes, alone</th>
                      <th className="px-4 py-2.5 text-right">Effort</th>
                      <th className="px-4 py-2.5 text-right">Points per hour</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {sorted.map((p) => {
                      const key = `${p.node_id}|${p.cve_id}`;
                      const max = Math.max(0.01, ...rows.map(points));
                      return (
                        <Fragment key={key}>
                          <tr
                            onClick={() => setOpen(open === key ? null : key)}
                            className={`cursor-pointer ${open === key ? "bg-muted" : ""}`}
                          >
                            <td className="px-4 py-2.5 font-semibold tabular">
                              {p.simulation_rank}
                            </td>
                            <td className="px-4 py-2.5 tabular text-muted-foreground">
                              {p.cvss_rank}
                            </td>
                            <td className="px-4 py-2.5">
                              {p.node_id}
                              {p.is_critical_asset && (
                                <span className="ml-2 text-[13px] text-muted-foreground">
                                  crown jewel
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 font-mono text-[13px]">{p.cve_id}</td>
                            <td className="px-4 py-2.5 text-right">
                              <CvssBadge cvss={p.cvss_score} />
                            </td>
                            <td className="px-4 py-2.5">
                              <span className="flex items-center gap-2">
                                <span className="h-2 w-24 rounded-r-[3px] bg-muted">
                                  <span
                                    className="dn-bar block h-full rounded-r-[3px]"
                                    style={{
                                      width: `${(points(p) / max) * 100}%`,
                                      backgroundColor: "var(--chart-1)",
                                    }}
                                  />
                                </span>
                                <span className="tabular">{pp(p)}</span>
                              </span>
                            </td>
                            <td className="px-4 py-2.5 text-right tabular">
                              {p.effort_hours != null ? `${p.effort_hours.toFixed(1)} h` : "–"}
                            </td>
                            <td className="px-4 py-2.5 text-right tabular">
                              {p.roi_score != null ? p.roi_score.toFixed(1) : "–"}
                            </td>
                          </tr>
                          {open === key && (
                            <tr>
                              <td colSpan={8} className="bg-pearl px-5 py-4 text-[14px]">
                                <ul className="max-w-[80ch] list-disc space-y-1 pl-5">
                                  <li>
                                    Applied alone, it lowers simulated attack success by {pp(p)}
                                    {baseline != null ? `, from ${percent(baseline)}` : ""}.
                                  </li>
                                  <li>
                                    CVSS {p.cvss_score.toFixed(1)} (
                                    {(p.cvss_severity ?? "unknown").toLowerCase()} severity) puts it
                                    at number {p.cvss_rank} of {rows.length} by CVSS alone.
                                  </li>
                                  <li>
                                    {p.node_type ?? "Asset"}
                                    {p.is_critical_asset ? ", a crown-jewel asset" : ""}. Estimated
                                    effort{" "}
                                    {p.effort_hours != null
                                      ? `${p.effort_hours.toFixed(1)} h`
                                      : "unknown"}
                                    .
                                  </li>
                                  {p.rationale_hint && <li>{p.rationale_hint}</li>}
                                </ul>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
            <p className="text-[13px] text-muted-foreground">
              How does this ranking do on attacks it never saw?{" "}
              <Link
                to="/benchmark"
                className="font-medium text-foreground underline underline-offset-2"
              >
                See the benchmark against CVSS
              </Link>
              .
            </p>
          </>
        )}

        <section className="panel overflow-hidden">
          <header className="flex items-start justify-between gap-3 border-b border-border px-5 py-3">
            <div>
              <h2 className="text-[15px] font-semibold">From live scanner findings</h2>
              <p className="text-[13px] text-muted-foreground">
                A heuristic priority for imported findings on real laptops, not a simulation result
              </p>
            </div>
            <SourceBadge source="live" detail="Live data" />
          </header>
          {liveRoi.error ? (
            <p className="p-5 text-attack">{liveRoi.error.message}</p>
          ) : !liveRoi.data?.ready ? (
            <EmptyState title="Not available yet.">
              Needs scanner findings with fix information for your live laptops (
              {liveRoi.data?.readiness.findings ?? 0} imported) and observed connections (
              {liveRoi.data?.readiness.relationships ?? 0}). Until then, use the simulated ranking
              above.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-[14px]">
                <thead className="border-b border-hairline text-left">
                  <tr>
                    <th className="px-4 py-2.5">Asset</th>
                    <th className="px-4 py-2.5">Finding</th>
                    <th className="px-4 py-2.5 text-right">CVSS</th>
                    <th className="px-4 py-2.5">Fix</th>
                    <th className="px-4 py-2.5 text-right">Effort</th>
                    <th className="px-4 py-2.5 text-right">Priority score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {liveRoi.data.results.map((r: any) => (
                    <tr key={`${r.node_id}-${r.cve_id}`}>
                      <td className="px-4 py-2.5">{r.hostname}</td>
                      <td className="px-4 py-2.5">
                        <span className="font-mono text-[13px]">{r.cve_id}</span>
                        <span className="block text-[12px] text-muted-foreground">{r.source}</span>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <CvssBadge cvss={Number(r.cvss_score)} />
                      </td>
                      <td className="px-4 py-2.5">{r.fix_available ? "Available" : "Validate"}</td>
                      <td className="px-4 py-2.5 text-right">{r.effort_hours} h</td>
                      <td className="px-4 py-2.5 text-right font-semibold">{r.roi_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
      {modal && canEditCost && <EffortModelDialog onClose={() => setModal(false)} />}
    </Shell>
  );
}

function EffortModelDialog({ onClose }: { onClose: () => void }) {
  const costModel = useCostModel();
  const update = useUpdateCostModel();
  const [responseKey, setResponseKey] = useState("");
  const [model, setModel] = useState<Pick<
    CostModel,
    "node_type_effort_hours" | "critical_asset_multiplier"
  > | null>(null);
  useEffect(() => {
    if (costModel.data?.model && !model)
      setModel({
        node_type_effort_hours: costModel.data.model.node_type_effort_hours,
        critical_asset_multiplier: costModel.data.model.critical_asset_multiplier,
      });
  }, [costModel.data, model]);
  const input =
    "mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] text-foreground";
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-6"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Effort estimates"
        className="animate-in fade-in zoom-in-95 duration-150 w-full max-w-md rounded-xl border border-border bg-card p-6 shadow-xl"
      >
        <h3 className="text-[18px] font-semibold">Effort estimates</h3>
        <p className="mt-1 text-[14px] text-muted-foreground">
          Hours to patch each asset type, used for effort and points per hour. Needs the Security
          Architect key.
        </p>
        {!model ? (
          <p className="mt-5 text-[14px] text-muted-foreground">Loading…</p>
        ) : (
          <div className="mt-5 grid grid-cols-2 gap-3">
            {Object.entries(model.node_type_effort_hours).map(([key, value]) => (
              <label key={key} className="block text-[13px] font-medium">
                {key} (hours)
                <input
                  type="number"
                  min={0.1}
                  step={0.1}
                  value={value}
                  onChange={(e) =>
                    setModel({
                      ...model,
                      node_type_effort_hours: {
                        ...model.node_type_effort_hours,
                        [key]: Number(e.target.value),
                      },
                    })
                  }
                  className={input}
                />
              </label>
            ))}
            <label className="col-span-2 block text-[13px] font-medium">
              Crown-jewel multiplier
              <input
                type="number"
                min={0.1}
                max={10}
                step={0.1}
                value={model.critical_asset_multiplier}
                onChange={(e) =>
                  setModel({ ...model, critical_asset_multiplier: Number(e.target.value) })
                }
                className={input}
              />
            </label>
            <label className="col-span-2 block text-[13px] font-medium">
              Security Architect key
              <input
                type="password"
                autoComplete="off"
                value={responseKey}
                onChange={(e) => setResponseKey(e.target.value)}
                className={input}
              />
            </label>
          </div>
        )}
        {update.error && <p className="mt-3 text-[13px] text-attack">{update.error.message}</p>}
        <div className="mt-6 flex justify-end gap-2">
          <button onClick={onClose} className={buttonQuiet}>
            Cancel
          </button>
          <button
            disabled={!model || !responseKey.trim() || update.isPending}
            onClick={() => model && update.mutate({ model, responseKey }, { onSuccess: onClose })}
            className={buttonPrimary}
          >
            {update.isPending ? "Saving…" : "Save estimates"}
          </button>
        </div>
      </div>
    </div>
  );
}
