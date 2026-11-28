/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Agents", to: "/agents" },
  { label: "Tools", to: "/tools" },
  { label: "Policies", to: "/policies" },
  { label: "Approvals", to: "/approvals" },
  { label: "Activity", milestone: "M6" },
  { label: "Test Lab", milestone: "M6" },
  { label: "Settings", to: "/settings" },
];
