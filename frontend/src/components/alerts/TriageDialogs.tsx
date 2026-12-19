import { useEffect, useState } from "react";

import { Button, Dialog, ErrorBanner, FieldLabel, Segmented, Select, TextArea, TextInput } from "@/components/ui/controls";
import { getActor } from "@/hooks/useActor";
import { DISPOSITION_LABEL, STATUS_LABEL } from "@/lib/format";
import { api } from "@/services/api";
import type { AlertFull, AlertStatus, Disposition } from "@/types/api";

/** Mirrors backend/app/services/triage.py TRANSITIONS; the API is the authority and returns 409 otherwise. */
export const NEXT_STATUS: Record<AlertStatus, AlertStatus[]> = {
  open: ["investigating", "contained", "resolved"],
  investigating: ["contained", "resolved"],
  contained: ["resolved"],
  resolved: ["open"],
};

export function dispositionsFor(from: AlertStatus): Disposition[] {
  return from === "open" ? ["false_positive", "benign_true_positive"] : ["true_positive", "benign_true_positive", "false_positive"];
}

function StatusFields(props: {
  from: AlertStatus;
  to: AlertStatus | "";
  setTo: (s: AlertStatus) => void;
  disposition: Disposition | "";
  setDisposition: (d: Disposition) => void;
  reason: string;
  setReason: (r: string) => void;
  options?: AlertStatus[];
}) {
  const options = props.options ?? NEXT_STATUS[props.from];
  return (
    <>
      <FieldLabel>New status</FieldLabel>
      <Select label="Status" value={props.to} onChange={(v) => props.setTo(v as AlertStatus)}
        options={[{ value: "", label: "Choose…" }, ...options.map((s) => ({ value: s, label: s === "open" ? "Reopen" : STATUS_LABEL[s] }))]} />
      {props.to === "resolved" && (
        <>
          <FieldLabel>Disposition</FieldLabel>
          <Select label="Disposition" value={props.disposition} onChange={(v) => props.setDisposition(v as Disposition)}
            options={[{ value: "", label: "Choose…" }, ...dispositionsFor(props.from).map((d) => ({ value: d, label: DISPOSITION_LABEL[d] }))]} />
        </>
      )}
      <FieldLabel>Reason (recorded in the audit trail)</FieldLabel>
      <TextArea label="Reason" value={props.reason} onChange={props.setReason} placeholder="Why are you making this change?" />
    </>
  );
}

export function StatusDialog({ alert, open, onClose, onDone, preset }: { alert: AlertFull; open: boolean; onClose: () => void; onDone: () => void; preset?: { to: AlertStatus; disposition?: Disposition } }) {
  const [to, setTo] = useState<AlertStatus | "">("");
  const [disposition, setDisposition] = useState<Disposition | "">("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (open) {
      setTo(preset?.to ?? "");
      setDisposition(preset?.disposition ?? "");
      setReason("");
      setError(null);
    }
  }, [open, preset?.to, preset?.disposition]);

  const ready = to && reason.trim() && (to !== "resolved" || disposition);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.updateAlert(alert.alert_id, { status: to, disposition: to === "resolved" ? disposition : undefined, reason, actor: getActor() });
      onDone();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={preset?.disposition === "false_positive" ? `Mark ${alert.alert_id} as false positive` : `Change status · ${alert.alert_id}`} open={open} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" busy={busy} disabled={!ready} onClick={submit}>Save</Button></>}>
      <p className="text-caption text-text-muted">Current status: {STATUS_LABEL[alert.status]}</p>
      <StatusFields from={alert.status} to={to} setTo={setTo} disposition={disposition} setDisposition={setDisposition} reason={reason} setReason={setReason} />
      <ErrorBanner error={error} />
    </Dialog>
  );
}

export function AssignDialog({ alert, open, onClose, onDone }: { alert: AlertFull; open: boolean; onClose: () => void; onDone: () => void }) {
  const [assignee, setAssignee] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (open) {
      setAssignee(alert.assignee ?? getActor());
      setError(null);
    }
  }, [open, alert.assignee]);
  const submit = async () => {
    setBusy(true);
    try {
      await api.updateAlert(alert.alert_id, { assignee: assignee.trim(), actor: getActor() });
      onDone();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={`Assign ${alert.alert_id}`} open={open} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" busy={busy} onClick={submit}>{assignee.trim() ? "Assign" : "Unassign"}</Button></>}>
      <FieldLabel>Assignee (leave empty to unassign)</FieldLabel>
      <TextInput label="Assignee" value={assignee} onChange={setAssignee} placeholder="analyst name" />
      <ErrorBanner error={error} />
    </Dialog>
  );
}

type BulkMode = "status" | "assign" | "case";

/** Applies one change to every selected alert; reports per-alert failures (e.g. 409s) instead of hiding them. */
export function BulkDialog({ alerts, open, onClose, onDone }: { alerts: AlertFull[]; open: boolean; onClose: () => void; onDone: (caseId?: string) => void }) {
  const [mode, setMode] = useState<BulkMode>("status");
  const [to, setTo] = useState<AlertStatus | "">("");
  const [disposition, setDisposition] = useState<Disposition | "">("");
  const [reason, setReason] = useState("");
  const [assignee, setAssignee] = useState("");
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [failures, setFailures] = useState<string[]>([]);
  useEffect(() => {
    if (open) {
      setTo(""); setDisposition(""); setReason(""); setAssignee(getActor()); setTitle(""); setFailures([]);
    }
  }, [open]);

  const statuses = [...new Set(alerts.flatMap((a) => NEXT_STATUS[a.status]))];
  // With mixed current statuses, offer the dispositions valid for the most restrictive source.
  const from: AlertStatus = alerts.some((a) => a.status === "open") ? "open" : alerts[0]?.status ?? "open";

  const submit = async () => {
    setBusy(true);
    setFailures([]);
    const actor = getActor();
    if (mode === "case") {
      try {
        const c = await api.createCase({ title: title.trim() || undefined, alert_ids: alerts.map((a) => a.alert_id), owner: actor, actor });
        onDone(c.case_id);
      } catch (e) {
        setFailures([(e as Error).message]);
      }
      setBusy(false);
      return;
    }
    const results = await Promise.allSettled(alerts.map((a) =>
      api.updateAlert(a.alert_id, mode === "status"
        ? { status: to, disposition: to === "resolved" ? disposition : undefined, reason, actor }
        : { assignee: assignee.trim(), actor })));
    const failed = results.flatMap((r, i) => (r.status === "rejected" ? [`${alerts[i].alert_id}: ${(r.reason as Error).message}`] : []));
    setBusy(false);
    if (failed.length) setFailures(failed);
    else onDone();
  };

  const ready = mode === "case" || mode === "assign" || (to && reason.trim() && (to !== "resolved" || disposition));
  return (
    <Dialog title={`Bulk actions · ${alerts.length} alert${alerts.length === 1 ? "" : "s"}`} open={open} onClose={onClose}
      footer={<><Button onClick={failures.length ? () => onDone() : onClose}>{failures.length ? "Close" : "Cancel"}</Button><Button variant="primary" busy={busy} disabled={!ready} onClick={submit}>Apply</Button></>}>
      <Segmented label="Action" value={mode} onChange={setMode} options={[["status", "Change status"], ["assign", "Assign"], ["case", "Open a case"]]} />
      {mode === "status" && (
        <StatusFields from={from} to={to} setTo={setTo} disposition={disposition} setDisposition={setDisposition} reason={reason} setReason={setReason} options={statuses} />
      )}
      {mode === "assign" && (
        <>
          <FieldLabel>Assignee (leave empty to unassign)</FieldLabel>
          <TextInput label="Assignee" value={assignee} onChange={setAssignee} />
        </>
      )}
      {mode === "case" && (
        <>
          <FieldLabel>Case title (optional)</FieldLabel>
          <TextInput label="Case title" value={title} onChange={setTitle} placeholder="Defaults to the highest-severity alert" />
          <p className="text-caption text-text-muted">The case gets a task checklist from each rule's playbook.</p>
        </>
      )}
      {failures.length > 0 && (
        <div role="alert" className="max-h-32 overflow-auto rounded-card border border-severity-critical-line bg-severity-critical-soft p-2 text-caption text-severity-critical">
          {failures.map((f) => <div key={f}>{f}</div>)}
        </div>
      )}
    </Dialog>
  );
}
