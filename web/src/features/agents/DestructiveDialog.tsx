import { useEffect, useState } from "react";
import { api, ApiError, type Impact } from "../../api/client";
import { Alert } from "../../components/Alert";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { TextField } from "../../components/TextField";

/**
 * Two-step destructive action (shared rule: dry run, explicit confirmation, audit).
 * 1. On open, the server is asked for a dry run and its impact is shown.
 * 2. The confirm button stays disabled until the exact confirmation text is typed.
 * 3. The real call repeats that text; the server checks it again and audits the change.
 * The body mounts only while open, so every opening starts from a fresh dry run.
 */
type Props = {
  open: boolean;
  title: string;
  confirmLabel: string;
  endpoint: `/api/${string}`;
  onDone: () => void;
  onCancel: () => void;
};

export function DestructiveDialog(props: Props) {
  return props.open ? <DestructiveDialogBody {...props} /> : null;
}

function DestructiveDialogBody({ title, confirmLabel, endpoint, onDone, onCancel }: Props) {
  const [impact, setImpact] = useState<Impact | null>(null);
  const [typed, setTyped] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .post<Impact>(endpoint, { dry_run: true })
      .then((result) => {
        if (!cancelled) setImpact(result);
      })
      .catch((err: unknown) => {
        if (!cancelled)
          setError(err instanceof ApiError ? err.detail : "Could not check the impact.");
      });
    return () => {
      cancelled = true;
    };
  }, [endpoint]);

  async function apply() {
    if (!impact) return;
    setBusy(true);
    setError(null);
    try {
      await api.post<Impact>(endpoint, { dry_run: false, confirm: typed, reason });
      onDone();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The action failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <ConfirmDialog
      open
      title={title}
      confirmLabel={confirmLabel}
      busy={busy}
      confirmDisabled={!impact || typed.trim() !== impact.confirm_with}
      onCancel={onCancel}
      onConfirm={() => void apply()}
    >
      {!impact && !error && <p role="status">Checking the impact…</p>}
      {error && <Alert tone="danger">{error}</Alert>}
      {impact && (
        <div className="space-y-3">
          <p>
            {impact.credentials_affected.length === 0
              ? "No active credentials are affected."
              : `${impact.credentials_affected.length} credential(s) affected: `}
            {impact.credentials_affected.map((k) => (
              <code key={k} className="mr-1 font-mono text-xs">
                {k}
              </code>
            ))}
          </p>
          {impact.pending_approvals_cancelled > 0 && (
            <p>{impact.pending_approvals_cancelled} open approval request(s) will be cancelled.</p>
          )}
          <p>
            {impact.reversible
              ? "This can be undone by resuming the agent."
              : "This cannot be undone."}{" "}
            It is recorded in the audit trail.
          </p>
          <TextField
            label="Reason (optional)"
            value={reason}
            onChange={setReason}
            maxLength={500}
          />
          <TextField
            label={`Type ${impact.confirm_with} to confirm`}
            value={typed}
            onChange={setTyped}
            required
          />
        </div>
      )}
    </ConfirmDialog>
  );
}
