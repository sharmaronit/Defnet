import { createContext, useContext, useMemo, useState, type ReactNode } from "react";

export type Role = "executive" | "architect" | "analyst";

export const ROLES: Array<{ id: Role; label: string; short: string }> = [
  { id: "executive", label: "Executive", short: "EX" },
  { id: "architect", label: "Security Architect", short: "SA" },
  { id: "analyst", label: "SOC Analyst", short: "AN" },
];

type Ctx = { role: Role; setRole: (r: Role) => void };
const RoleContext = createContext<Ctx>({ role: "architect", setRole: () => {} });

export function RoleProvider({ children }: { children: ReactNode }) {
  const [role, setRole] = useState<Role>(() => {
    if (typeof window === "undefined") return "architect";
    const stored = window.localStorage.getItem("defnet-role");
    return stored === "executive" || stored === "architect" || stored === "analyst" ? stored : "architect";
  });
  const updateRole = (nextRole: Role) => {
    setRole(nextRole);
    if (typeof window !== "undefined") window.localStorage.setItem("defnet-role", nextRole);
  };
  const value = useMemo(() => ({ role, setRole: updateRole }), [role]);
  return <RoleContext.Provider value={value}>{children}</RoleContext.Provider>;
}

export const useRole = () => useContext(RoleContext);

export const can = {
  runSimulation: (r: Role) => r !== "executive",
  editCostModel: (r: Role) => r === "architect",
  viewTelemetry: (r: Role) => r !== "executive",
  respondToEndpoint: (r: Role) => r === "architect" || r === "analyst",
};

export const roleLabel = (r: Role) => ROLES.find((x) => x.id === r)!.label;
