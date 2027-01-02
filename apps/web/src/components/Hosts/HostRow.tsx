import { api, failureText, type HostView } from "@web/api";
import { rowReason, StatusBadge } from "@web/components/Hosts/StatusBadge";
import { Toggle } from "@web/components/Hosts/Toggle";
import { useStatus } from "@web/status/StatusProvider";
import { useState } from "react";

export function HostRow({
  host,
  selected,
  onSelect,
}: {
  host: HostView;
  selected: boolean;
  onSelect: () => void;
}) {
  const { refresh } = useStatus();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reason = rowReason(host.row);

  const toggle = async (on: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await (on ? api.enableHost(host.id) : api.disableHost(host.id));
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setBusy(false);
      await refresh();
    }
  };

  return (
    <li className="workspace-row" data-selected={selected}>
      <div className="flex items-center gap-2">
        <button type="button" className="host-select" onClick={onSelect} aria-pressed={selected}>
          <span className="host-glyph" aria-hidden="true">
            ›_
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate font-semibold">{host.name}</span>
            <span className="hint block truncate">
              {host.user}@{host.address}
              {host.port === 22 ? "" : `:${host.port}`}
            </span>
          </span>
        </button>
        <Toggle
          checked={host.enabled}
          label={`Connect ${host.name}`}
          disabled={busy}
          onChange={toggle}
        />
      </div>
      <div className="workspace-row-status">
        <StatusBadge row={host.row} />
        {reason && <span className="hint wrap-anywhere">{reason}</span>}
        {error && !reason && (
          <span className="error-text wrap-anywhere" role="alert">
            {error}
          </span>
        )}
      </div>
    </li>
  );
}
