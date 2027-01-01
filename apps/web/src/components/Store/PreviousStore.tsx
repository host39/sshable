import { api, failureText, type PreviousCopy } from "@web/api";
import Button from "@web/components/Button/Button";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, useState } from "react";

export const PreviousStore: FC<{ copy: PreviousCopy }> = ({ copy }) => {
  const { refresh } = useStatus();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const date = copy.modified === null ? null : new Date(copy.modified * 1000).toLocaleString();

  const open = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.openPreviousStore();
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel">
      <p className="text-sm">
        Previous copy, epoch {copy.epoch}
        {date ? `, saved ${date}` : ""}
      </p>
      <p className="hint">Unlocking this copy restores it and preserves the damaged file.</p>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <Button variant="white" onClick={open} disabled={busy}>
        Open Previous Copy
      </Button>
    </div>
  );
};
