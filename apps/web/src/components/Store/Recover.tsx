import { api, failureText, isRollback } from "@web/api";
import Button from "@web/components/Button/Button";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";

type RecoverProps = {
  /** The file is an older copy and the person was told so: recovering opens it anyway. */
  anyway: boolean;
  onRollback: () => void;
};

/** Opens the store with its recovery key and sets a new password. */
export const Recover: FC<RecoverProps> = ({ anyway, onRollback }) => {
  const { refresh } = useStatus();
  const [shown, setShown] = useState(false);
  const [key, setKey] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const recover = async (event: FormEvent) => {
    event.preventDefault();
    if (next !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.recover(key, next, anyway);
      await refresh();
    } catch (failure) {
      if (isRollback(failure)) {
        onRollback();
      }
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  if (!shown) {
    return (
      <button type="button" className="text-button self-start" onClick={() => setShown(true)}>
        Use Recovery Key
      </button>
    );
  }
  return (
    <form onSubmit={recover} className="panel">
      <h2 className="text-sm font-semibold">Recovery Key</h2>
      <label className="field-label">
        Recovery Key
        <textarea
          className="field mono"
          rows={3}
          autoComplete="off"
          spellCheck={false}
          value={key}
          onChange={(event) => setKey(event.target.value)}
          required
        />
      </label>
      <label className="field-label">
        New Password
        <input
          className="field"
          type="password"
          autoComplete="new-password"
          value={next}
          onChange={(event) => setNext(event.target.value)}
          required
        />
      </label>
      <label className="field-label">
        Confirm New Password
        <input
          className="field"
          type="password"
          autoComplete="new-password"
          value={confirm}
          onChange={(event) => setConfirm(event.target.value)}
          required
        />
      </label>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <Button type="submit" disabled={busy}>
        {anyway ? "Open Anyway" : "Unlock and Set Password"}
      </Button>
    </form>
  );
};
