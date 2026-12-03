import { useEffect, useRef, useState } from "react";
import type { LiveAttack, SimulationJob } from "@/lib/api";
import { LIVE_HOP_MS } from "@/components/soc/NetworkFlow";
import { buttonQuiet } from "@/components/soc/Shell";
import { percent } from "@/lib/format";

/**
 * Live view of a world-model run in progress. Everything here is driven by the
 * real counts the backend reports after each simulated attack; nothing is faked.
 */

function prefersReducedMotion() {
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

/** Eases a number towards its new value so counters tick instead of jumping. */
function useTweened(value: number, ms = 380) {
  const [shown, setShown] = useState(value);
  const current = useRef(value);
  useEffect(() => {
    if (prefersReducedMotion()) {
      current.current = value;
      setShown(value);
      return;
    }
    const from = current.current;
    const start = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const k = Math.min(1, (now - start) / ms);
      const v = from + (value - from) * (1 - Math.pow(1 - k, 3));
      current.current = v;
      setShown(v);
      if (k < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value, ms]);
  return shown;
}

/** The newest 6 attacks, refreshed at most once per `ms` so the feed stays readable. */
function useThrottled(recent: LiveAttack[], ms: number) {
  const [shown, setShown] = useState<LiveAttack[]>([]);
  const latest = useRef(recent);
  latest.current = recent;
  useEffect(() => {
    const take = () => setShown([...latest.current].reverse().slice(0, 6));
    take();
    const timer = window.setInterval(take, ms);
    return () => window.clearInterval(timer);
  }, [ms]);
  return shown;
}

function Ticker({ value, format = (v) => Math.round(v).toLocaleString() }: { value: number; format?: (v: number) => string }) {
  return <>{format(useTweened(value))}</>;
}

export function duration(seconds: number) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

/**
 * Picks one attacker to show on the map at a calm pace: the newest one that
 * moved, then waits until its animation has played before taking the next.
 */
export function useSampledAttack(job: SimulationJob | undefined) {
  const [shown, setShown] = useState<LiveAttack | null>(null);
  const latest = useRef<SimulationJob | undefined>(job);
  latest.current = job;
  const running = job?.status === "running";

  useEffect(() => {
    if (!running) {
      setShown(null);
      return;
    }
    let timer = 0;
    let lastEpisode = 0;
    const next = () => {
      const recent = latest.current?.recent ?? [];
      const pick = [...recent].reverse().find((a) => a.episode > lastEpisode && a.hops.length > 0);
      let wait = 400;
      if (pick) {
        lastEpisode = pick.episode;
        setShown(pick);
        wait = pick.hops.length * LIVE_HOP_MS + 1000;
      }
      timer = window.setTimeout(next, wait);
    };
    next();
    return () => window.clearTimeout(timer);
  }, [running]);
  return shown;
}

/** Progress bar, speed, time left and a Stop button, under the run settings. */
export function LiveProgress({ job, onStop, stopping }: { job: SimulationJob; onStop: () => void; stopping: boolean }) {
  const share = job.total ? job.done / job.total : 0;
  return (
    <div className="mt-4" aria-live="polite">
      <div
        className="relative h-2.5 overflow-hidden rounded-full bg-muted"
        role="progressbar"
        aria-label="Simulation progress"
        aria-valuemin={0}
        aria-valuemax={job.total}
        aria-valuenow={job.done}
      >
        <div className="dn-progress h-full rounded-full" style={{ width: `${share * 100}%`, backgroundColor: "var(--chart-2)" }} />
        <div className="dn-sheen pointer-events-none absolute inset-y-0 left-0 w-1/3 bg-gradient-to-r from-transparent via-white/35 to-transparent" />
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[13px]">
        <span className="tabular">
          <span className="font-medium">
            <Ticker value={job.done} />
          </span>{" "}
          of {job.total.toLocaleString()} simulated attacks ({Math.floor(share * 100)}%)
        </span>
        <span className="flex items-center gap-3 text-muted-foreground">
          <span className="tabular">
            {job.attacks_per_second > 0 ? `${job.attacks_per_second.toLocaleString()} per second` : "Starting the world model…"}
            {job.eta_seconds != null && job.done > 0 ? `, about ${duration(job.eta_seconds)} left` : ""}
          </span>
          <button onClick={onStop} disabled={stopping} className={`${buttonQuiet} py-1`}>
            {stopping ? "Stopping…" : "Stop"}
          </button>
        </span>
      </div>
    </div>
  );
}

const OUTCOME = {
  reached: { color: "var(--chart-2)", label: "Reached a crown jewel" },
  detected: { color: "var(--chart-1)", label: "Detected and stopped" },
  ranOut: { color: "var(--chart-neutral)", label: "Ran out of options" },
} as const;

function outcomeOf(a: LiveAttack) {
  return a.reached ? OUTCOME.reached : a.detected ? OUTCOME.detected : OUTCOME.ranOut;
}

function describe(a: LiveAttack) {
  const last = a.path[a.path.length - 1] ?? "the entry point";
  const tries = `${a.steps} ${a.steps === 1 ? "try" : "tries"}`;
  if (a.reached) return <>reached <strong className="font-medium">{last}</strong> in {tries}</>;
  if (a.detected) return <>was detected at <strong className="font-medium">{last}</strong> after {tries}</>;
  return <>ran out of options at <strong className="font-medium">{last}</strong> after {tries}</>;
}

/** Ticking outcome counters, the success rate so far, and a feed of the latest attacks. */
export function LivePanel({ job, nodeTypes }: { job: SimulationJob; nodeTypes: Record<string, string | undefined> }) {
  const counters = [
    { ...OUTCOME.reached, value: job.reached },
    { ...OUTCOME.detected, value: job.detected },
    { ...OUTCOME.ranOut, value: job.ran_out },
  ];
  const busiest = Object.entries(job.node_hits).sort((a, b) => b[1] - a[1])[0];
  const feed = useThrottled(job.recent, 1100);
  return (
    <div>
      <p className="flex items-center gap-2 text-[12px] font-medium text-muted-foreground">
        <span className="relative flex h-2 w-2">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full opacity-60" style={{ backgroundColor: "var(--chart-2)" }} />
          <span className="relative inline-flex h-2 w-2 rounded-full" style={{ backgroundColor: "var(--chart-2)" }} />
        </span>
        Live, {job.transition_engine === "gnn" ? "learned GNN" : "rule-based"} world model, seed {job.seed}
      </p>
      <p className="mt-3 text-[12px] text-muted-foreground">Attacks that reached a crown jewel so far</p>
      <p className="text-[34px] font-semibold leading-tight tabular">
        <Ticker value={job.success_rate * 100} format={(v) => `${v.toFixed(1)}%`} />
      </p>
      <span className="mt-1 flex h-2 overflow-hidden rounded-full bg-muted" aria-hidden="true">
        {counters.map((c) => (
          <span key={c.label} className="dn-progress h-full" style={{ width: `${job.done ? (c.value / job.done) * 100 : 0}%`, backgroundColor: c.color }} />
        ))}
      </span>
      <dl className="mt-3 space-y-1.5 text-[13px]">
        {counters.map((c) => (
          <div key={c.label} className="flex items-center justify-between gap-3">
            <dt className="flex items-center gap-2 text-muted-foreground">
              <i className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: c.color }} aria-hidden="true" />
              {c.label}
            </dt>
            <dd className="font-medium tabular">
              <Ticker value={c.value} />
            </dd>
          </div>
        ))}
      </dl>
      {busiest && job.done > 0 && (
        <p className="mt-3 text-[12px] text-muted-foreground">
          Most taken so far: <span className="font-medium text-foreground">{busiest[0]}</span>
          {nodeTypes[busiest[0]] ? ` (${nodeTypes[busiest[0]]})` : ""}, in {percent(busiest[1] / job.done)} of attacks
        </p>
      )}

      <h3 className="mt-5 border-t border-border pt-4 text-[13px] font-medium">Latest attacks</h3>
      <ol key={feed[0]?.episode ?? 0} className="dn-fade mt-2 space-y-0.5" aria-label="Latest simulated attacks">
        {feed.map((a) => (
          <li key={a.episode} className="flex items-start gap-2 rounded px-1.5 py-1 text-[12.5px] leading-snug">
            <i className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: outcomeOf(a).color }} title={outcomeOf(a).label} />
            <span className="min-w-0">
              <span className="tabular text-muted-foreground">#{a.episode}</span> {describe(a)}
            </span>
          </li>
        ))}
        {feed.length === 0 && <li className="text-[12.5px] text-muted-foreground">Loading the world model…</li>}
      </ol>
    </div>
  );
}
