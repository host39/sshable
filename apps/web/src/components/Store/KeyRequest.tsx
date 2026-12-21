import { api, failureText, wantsPin } from "@web/api";
import Button from "@web/components/Button/Button";
import { type FC, type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";

type KeyRequestProps = {
  /** Starts the request; `pin` is `null` until the key asks for it. */
  request: (pin: string | null) => Promise<void>;
  label: string;
  /** Shown while the key blinks. */
  touch: string;
  /** Extra text or actions for a failure. */
  onFailure?: (failure: unknown) => void;
  children?: ReactNode;
};

/** Asks a connected security key (#15): its PIN when it wants one, then a touch. */
export const KeyRequest: FC<KeyRequestProps> = ({ request, label, touch, onFailure, children }) => {
  const [asked, setAsked] = useState(false);
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Leaving the page stops a key that still blinks.
  const waiting = useRef(false);
  useEffect(
    () => () => {
      if (waiting.current) {
        api.cancelRequest();
      }
    },
    []
  );

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    waiting.current = true;
    setError(null);
    try {
      await request(asked && pin !== "" ? pin : null);
      setAsked(false);
    } catch (failure) {
      if (wantsPin(failure)) {
        setAsked(true);
      }
      // The first ask is a normal step, not an error: the field that appears says it.
      setError(wantsPin(failure) && !asked ? null : failureText(failure));
      onFailure?.(failure);
    } finally {
      waiting.current = false;
      setPin("");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      {children}
      {asked && (
        <label className="field-label">
          Security Key PIN
          <input
            className="field"
            type="password"
            autoComplete="off"
            // biome-ignore lint/a11y/noAutofocus: the key asked for it just now
            autoFocus
            value={pin}
            disabled={busy}
            onChange={(event) => setPin(event.target.value)}
            required
          />
        </label>
      )}
      {busy && (
        <p role="status" className="text-sm font-medium">
          {touch}
        </p>
      )}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          {label}
        </Button>
        {busy && (
          <Button variant="white" onClick={() => api.cancelRequest()}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
};
