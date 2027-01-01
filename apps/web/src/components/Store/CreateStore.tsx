import { api, failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";

/** First start: create a store with a password, or open one copied from another computer. */
export const CreateStore: FC<{ problem: string | null; allowCreate?: boolean }> = ({
  problem,
  allowCreate = true,
}) => {
  const { refresh } = useStatus();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(problem);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    if (password !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.createStore(password);
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  const open = async () => {
    setError(null);
    try {
      if (await api.openStore()) {
        await refresh();
      }
    } catch (failure) {
      setError(failureText(failure));
    }
  };

  const title = allowCreate ? "Create Store" : "Open Store";
  return (
    <section aria-labelledby="create-heading" className="flex flex-col gap-4">
      <PageTitle page={title} />
      <h1 id="create-heading" className="page-heading">
        {title}
      </h1>
      {allowCreate ? (
        <form onSubmit={create} className="panel">
          <p className="text-sm">
            Every host and secret is kept in one encrypted file on this computer, opened with this
            password.
          </p>
          <label className="field-label">
            Password
            <input
              className="field"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          <label className="field-label">
            Confirm Password
            <input
              className="field"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(event) => setConfirm(event.target.value)}
              required
            />
          </label>
          <p className="hint">
            A forgotten password cannot be reset. Add security keys or a recovery key in Settings to
            have another way in.
          </p>
          {error && (
            <p role="alert" className="error-text">
              {error}
            </p>
          )}
          <Button type="submit" disabled={busy}>
            {busy ? "Creating" : "Create Store"}
          </Button>
        </form>
      ) : (
        error && (
          <p role="alert" className="error-text">
            {error}
          </p>
        )
      )}
      <div className="panel">
        {allowCreate && <p className="text-sm">Copied a store from another computer?</p>}
        <Button variant="white" onClick={open}>
          Open Store
        </Button>
      </div>
    </section>
  );
};
