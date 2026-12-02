import type { PatchRow } from "./api";

/** 0.123 -> "12.3%" */
export function percent(value: number | undefined | null, digits = 1) {
  return `${((value ?? 0) * 100).toFixed(digits)}%`;
}

/**
 * Simulated effect of one patch, in percentage points of attack success.
 * risk_reduction_pp is already in points; simulation_impact is a fraction.
 */
export function pp(row: Pick<PatchRow, "risk_reduction_pp" | "simulation_impact">, digits = 1) {
  const points = row.risk_reduction_pp ?? (row.simulation_impact ?? 0) * 100;
  return `${points.toFixed(digits)} pts`;
}

/** Saved paths come as an array or as "a -> b -> c" text. */
export function pathNodes(path: string | string[] | undefined | null): string[] {
  if (!path) return [];
  if (Array.isArray(path)) return path;
  return path
    .split(/\s*(?:->|→)\s*/)
    .map((part) => part.trim())
    .filter(Boolean);
}
