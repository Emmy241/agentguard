import type { RiskTier } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

const LABEL: Record<RiskTier, string> = {
  low: "Low risk",
  medium: "Medium risk",
  high: "High risk",
  critical: "Critical risk",
};

/** Risk is always spelled out; colour is supplementary. */
export function RiskBadge({ tier }: { tier: RiskTier }) {
  const tone = tier === "low" ? "neutral" : tier === "medium" ? "warning" : "danger";
  return <StatusBadge tone={tone} label={LABEL[tier]} />;
}
