import { api, failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, useState } from "react";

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
  const [key, setKey] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<"replace" | "remove" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const exists = status?.recoveryKey ?? false;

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
      setBusy(false);
    }
  };

  const make = () => act(api.newRecoveryKey);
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
      {!key && !exists && (
        <Button className="self-start" disabled={busy} onClick={make}>
          Make Recovery Key
        </Button>
      )}
      {!key && exists && (
        <div className="flex gap-2">
          <Button
            variant="white"
            disabled={busy}
            onClick={() => (confirming === "replace" ? make() : setConfirming("replace"))}
          >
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
      )}
    </section>
  );
};
