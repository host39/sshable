import { api, failureText, type HostView, keepForm } from "@web/api";
import Button from "@web/components/Button/Button";
import { rowReason, StatusBadge } from "@web/components/Hosts/StatusBadge";
import { hostPath } from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { useState } from "react";
import { useNavigate } from "react-router-dom";

export function HostDetails({ host, onClose }: { host: HostView; onClose: () => void }) {
  const { refresh } = useStatus();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);
  const reason = rowReason(host.row);

  const run = async (action: () => Promise<void>, success?: string) => {
    setBusy(true);
    setNote(null);
    try {
      await action();
      if (success) setNote({ text: success, error: false });
      await refresh();
    } catch (error) {
      setNote({ text: failureText(error), error: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="host-details" aria-label={`Details for ${host.name}`}>
      <header className="page-header">
        <h2 className="page-heading wrap-anywhere">{host.name}</h2>
        <button className="text-button" type="button" onClick={onClose} disabled={busy}>
          Close
        </button>
      </header>
      <div>
        <StatusBadge row={host.row} />
      </div>
      {reason && <p className="hint">{reason}</p>}
      <dl className="host-properties">
        <dt>Address</dt>
        <dd>{host.address}</dd>
        <dt>User</dt>
        <dd>{host.user}</dd>
        <dt>Port</dt>
        <dd>{host.port}</dd>
        <dt>Trusted keys</dt>
        <dd>{host.hostKeys.length}</dd>
      </dl>
      {note && (
        <p role={note.error ? "alert" : "status"} className={note.error ? "error-text" : "hint"}>
          {note.text}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button data-dialog-focus onClick={() => navigate(hostPath(host.id))} disabled={busy}>
          Edit
        </Button>
        <Button
          variant="white"
          disabled={busy || host.hostKeys.length === 0}
          onClick={() => run(() => api.testHost(host.id, keepForm(host)), "The connection works.")}
        >
          Test Connection
        </Button>
        {reason && (
          <Button
            variant="white"
            disabled={busy}
            onClick={() => run(() => (host.enabled ? api.retry(host.id) : api.enableHost(host.id)))}
          >
            Retry
          </Button>
        )}
      </div>
      {confirming ? (
        <div className="flex flex-col gap-2">
          <p>Remove {host.name} and its saved settings?</p>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="red"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await api.removeHost(host.id);
                  onClose();
                })
              }
            >
              Remove Host
            </Button>
            <Button variant="white" disabled={busy} onClick={() => setConfirming(false)}>
              Keep Host
            </Button>
          </div>
        </div>
      ) : (
        <button
          className="text-button destructive-link self-start"
          type="button"
          disabled={busy}
          onClick={() => setConfirming(true)}
        >
          Remove Host
        </button>
      )}
    </section>
  );
}
