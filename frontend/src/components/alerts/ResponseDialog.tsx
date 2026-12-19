import { useEffect, useState } from "react";

import { Button, Dialog, ErrorBanner, FieldLabel, Select, TextArea } from "@/components/ui/controls";
import { getActor } from "@/hooks/useActor";
import { api } from "@/services/api";
import type { ManualAction } from "@/types/api";

export const ACTION_LABEL: Record<string, string> = {
  quarantine_flag: "Quarantine flag",
  soc_webhook: "SOC webhook",
  audit_log: "Audit entry",
  analyst_queue: "Analyst review queue",
};

const ACTION_HELP: Record<ManualAction, string> = {
  quarantine_flag:
    "Records the alert's resource as quarantined. A file inside the sample workspace is copied to .quarantine/; the original is never modified or deleted. Simulated in v0.1.",
  soc_webhook: "Sends a signed notification to the configured webhook (the built-in mock by default; nothing leaves the machine).",
};

export type ResponseMode = { action?: ManualAction; kind: "run" | "retry" | "approve" };

export function ResponseDialog({ alertId, open, mode, onClose, onDone }: { alertId: string; open: boolean; mode: ResponseMode; onClose: () => void; onDone: () => void }) {
  const [action, setAction] = useState<ManualAction | "">("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (open) {
      setAction(mode.action ?? "");
      setReason("");
      setError(null);
    }
  }, [open, mode.action]);

  const submit = async () => {
    if (!action) return;
    setBusy(true);
    setError(null);
    try {
      await api.runResponse(alertId, { action, reason: reason.trim(), actor: getActor() });
      onDone();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  const title = mode.kind === "approve" ? `Approve quarantine · ${alertId}` : mode.kind === "retry" ? `Retry ${ACTION_LABEL[mode.action ?? ""] ?? "action"} · ${alertId}` : `Run response · ${alertId}`;
  const verb = mode.kind === "approve" ? "Approve and run" : mode.kind === "retry" ? "Retry" : "Run";
  return (
    <Dialog title={title} open={open} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" busy={busy} disabled={!action || reason.trim().length < 3} onClick={submit}>{verb}</Button></>}>
      {mode.kind === "run" && (
        <>
          <FieldLabel>Action</FieldLabel>
          <Select label="Action" value={action} onChange={(v) => setAction(v as ManualAction)}
            options={[{ value: "", label: "Choose…" }, { value: "quarantine_flag", label: ACTION_LABEL.quarantine_flag }, { value: "soc_webhook", label: ACTION_LABEL.soc_webhook }]} />
        </>
      )}
      {action && <p className="text-caption text-text-secondary">{ACTION_HELP[action]}</p>}
      <FieldLabel>Reason (recorded in the audit trail)</FieldLabel>
      <TextArea label="Reason" value={reason} onChange={setReason} placeholder="Why are you running this action?" />
      <p className="text-caption text-text-muted">Actions are idempotent: each runs at most once per alert and severity. Only actions allowed in Settings → Response policy can be run by hand.</p>
      <ErrorBanner error={error} />
    </Dialog>
  );
}
