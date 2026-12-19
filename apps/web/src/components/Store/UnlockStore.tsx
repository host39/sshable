import { api, failureText, isRollback } from "@web/api";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";

/** The locked store: the password unlocks it. Open Anyway accepts an older copy (ADR-002). */
export const UnlockStore: FC = () => {
  const { refresh } = useStatus();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rollback, setRollback] = useState(false);

  const unlock = async (anyway: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await api.unlock(password, anyway);
      setPassword("");
      setRollback(false);
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
      setRollback(isRollback(failure));
    } finally {
      setBusy(false);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    unlock(false);
  };

  return (
    <section aria-labelledby="unlock-heading" className="flex flex-col gap-4">
      <PageTitle page="Unlock" />
      <h1 id="unlock-heading" className="page-heading">
        Locked
      </h1>
      <form onSubmit={submit} className="panel">
        <label className="field-label">
          Password
          <input
            className="field"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        {error && (
          <p role="alert" className="error-text">
            {error}
          </p>
        )}
        {rollback && (
          <>
            <p className="hint">
              Open Anyway only if you copied an older store here on purpose. Changes made since that
              copy are not in it.
            </p>
            <Button variant="red" disabled={busy} onClick={() => unlock(true)}>
              Open Anyway
            </Button>
          </>
        )}
        <Button type="submit" disabled={busy}>
          {busy ? "Unlocking" : "Unlock"}
        </Button>
      </form>
    </section>
  );
};
