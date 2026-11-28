import type { SimulatedDecision } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

/** Allow / deny / approval are always spelled out, never colour alone. */
export function DecisionBadge({ effect }: { effect: SimulatedDecision["effect"] }) {
  if (effect === "allow") return <StatusBadge tone="success" label="Allowed" />;
  if (effect === "require_approval")
    return <StatusBadge tone="warning" label="Approval required" />;
  return <StatusBadge tone="danger" label="Denied" />;
}
