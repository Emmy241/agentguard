/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  id: string;
  label: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview" },
  { id: "agents", label: "Agents", milestone: "M2" },
  { id: "tools", label: "Tools", milestone: "M3" },
  { id: "policies", label: "Policies", milestone: "M4" },
  { id: "approvals", label: "Approvals", milestone: "M5" },
  { id: "activity", label: "Activity", milestone: "M6" },
  { id: "test-lab", label: "Test Lab", milestone: "M6" },
  { id: "settings", label: "Settings", milestone: "M1" },
];
