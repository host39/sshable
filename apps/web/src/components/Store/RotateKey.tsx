import { api, failureText, type RotationView } from "@web/api";
import Button from "@web/components/Button/Button";
import { KeyRequest } from "@web/components/Store/KeyRequest";
import { ShownKey } from "@web/components/Store/RecoveryKey";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";

/** Rotate Store Key (#50): the password, then a touch of each security key. */
export const RotateKey: FC = () => {
  const { status, refresh } = useStatus();
  const [password, setPassword] = useState("");
  const [left, setLeft] = useState<string[]>([]);
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const advance = async (view: RotationView) => {
    setLeft(view.left);
    setRecoveryKey(view.recoveryKey);
    setDone(view.left.length === 0);
    await refresh();
  };

  const start = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setDone(false);
    setError(null);
    try {
      await advance(await api.rotateStoreKey(status?.password ? password : null));
      setPassword("");
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-labelledby="rotate-heading" className="panel">
      <h2 id="rotate-heading" className="text-sm font-semibold">
        Rotate Store Key
      </h2>
      {left.length > 0 ? (
        <>
          <p className="text-sm">
            Still to touch: <strong>{left.join(", ")}</strong>
          </p>
          <p className="hint">
            Connect one at a time. Nothing changes until the last one is done. If you lost one, stop
            and remove it first.
          </p>
          <KeyRequest
            request={async (pin, device) => advance(await api.rotateSecurityKey(pin, device))}
            label="Use Connected Key"
            touch="Touch your security key when it blinks."
          />
          <button type="button" className="text-button self-start" onClick={() => setLeft([])}>
            Stop Rotating
          </button>
        </>
      ) : (
        <form onSubmit={start} className="flex flex-col gap-3">
          <p className="hint">
            Do this after you lost a security key or someone learned the password. Remove the key or
            change the password first. Older copies of the store then open nothing you save from now
            on.
            {status?.recoveryKey && " You get a new recovery key; the old one stops working."}
          </p>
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
            </label>
          )}
          <Button type="submit" className="self-start" disabled={busy}>
            {busy ? "Rotating" : "Rotate Store Key"}
          </Button>
        </form>
      )}
      {done && (
        <p role="status" className="hint">
          Rotated. Copies made before still show what they held then, so delete them.
        </p>
      )}
      {recoveryKey && <ShownKey value={recoveryKey} onDone={() => setRecoveryKey(null)} />}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </section>
  );
};
