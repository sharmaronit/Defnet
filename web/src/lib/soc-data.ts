export type NodeKind = "laptop" | "server" | "database" | "firewall" | "domain-controller" | "cloud";

export type SocNode = {
  id: string;
  label: string;
  kind: NodeKind;
  ip: string;
  segment: string;
  critical: boolean;
  exposure: number; // 0-100
  x: number; // % on mini-map
  y: number;
};


