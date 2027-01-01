import { api, failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { CredentialConfirmation } from "@web/components/Store/CredentialConfirmation";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";

/** A new recovery key, the one time it is shown. */
export const ShownKey: FC<{ value: string; onDone: () => void }> = ({ value, onDone }) => (
  <div role="status" className="flex flex-col gap-2">
    <p className="mono select-all break-words rounded-md border border-gray-300 p-2 dark:border-gray-600">
      {value}
    </p>
    <p className="text-sm font-medium">
      Write it down on paper now. SSHable does not show it again.
    </p>
    <Button className="self-start" onClick={onDone}>
      I Wrote It Down
    </Button>
  </div>
);

/** Makes, replaces and removes the optional recovery key. The key is shown once, here. */
export const RecoveryKey: FC = () => {
  const { status, refresh } = useStatus();
  const [verified, setVerified] = useState(false);
  const [key, setKey] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [confirming, setConfirming] = useState<"replace" | "remove" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const exists = status?.recoveryKey ?? false;
  const needsVerification = status?.password === false && !verified;

  const act = async (action: () => Promise<string | null>) => {
    setBusy(true);
    setConfirming(null);
    setError(null);
    try {
      setKey(await action());
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setVerified(false);
      setBusy(false);
    }
  };

  const make = (event: FormEvent) => {
    event.preventDefault();
    if (exists && confirming !== "replace") {
      setConfirming("replace");
      return;
    }
    act(async () => {
      const made = await api.newRecoveryKey(status?.password ? password : null);
      setPassword("");
      return made;
    });
  };
  const remove = () =>
    act(async () => {
      await api.removeRecoveryKey();
      return null;
    });

  return (
    <section aria-labelledby="recovery-key-heading" className="panel">
      <h2 id="recovery-key-heading" className="text-sm font-semibold">
        Recovery Key
      </h2>
      <p className="hint">
        Opens the store when the password and security keys are lost. Anyone who has it and the
        store file can read everything.
      </p>
      {key && <ShownKey value={key} onDone={() => setKey(null)} />}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      {!key && needsVerification && (
        <CredentialConfirmation change="makeRecoveryKey" onConfirmed={() => setVerified(true)} />
      )}
      {!key && (
        <form onSubmit={make} className="flex flex-col gap-3">
          {status?.password && (
            <label className="field-label">
              Store Password
              <input
                className="field"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
              {exists && <span className="hint font-normal">Only to replace the key.</span>}
            </label>
          )}
          {exists ? (
            <div className="flex gap-2">
              <Button type="submit" variant="white" disabled={busy || needsVerification}>
                {confirming === "replace" ? "Replace the Old One" : "Replace"}
              </Button>
              <Button
                variant="white"
                disabled={busy}
                onClick={() => (confirming === "remove" ? remove() : setConfirming("remove"))}
              >
                {confirming === "remove" ? "Remove for Good" : "Remove"}
              </Button>
            </div>
          ) : (
            <Button type="submit" className="self-start" disabled={busy || needsVerification}>
              Make Recovery Key
            </Button>
          )}
        </form>
      )}
    </section>
  );
};
