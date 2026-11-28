/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Agents", milestone: "M2" },
  { label: "Tools", milestone: "M3" },
  { label: "Policies", milestone: "M4" },
  { label: "Approvals", milestone: "M5" },
  { label: "Activity", milestone: "M6" },
  { label: "Test Lab", milestone: "M6" },
  { label: "Settings", to: "/settings" },
];
