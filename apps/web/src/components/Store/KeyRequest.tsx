import { api, type Failure, failureText, type KeyChoice, wantsKeyChoice, wantsPin } from "@web/api";
import Button from "@web/components/Button/Button";
import { type FC, type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";

type KeyRequestProps = {
  /** Starts the request; `pin` is `null` until the key asks for it. */
  request: (pin: string | null, device: string | null) => Promise<void>;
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
  const [choices, setChoices] = useState<KeyChoice[]>([]);
  const [device, setDevice] = useState("");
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

  const discover = async () => {
    setDevice("");
    setAsked(false);
    setPin("");
    setError(null);
    try {
      setChoices(await api.securityKeyChoices());
    } catch (failure) {
      setChoices([]);
      setError(failureText(failure));
    }
  };

  const handleFailure = async (failure: unknown) => {
    if (wantsKeyChoice(failure)) {
      await discover();
      return;
    }
    const needsPin = wantsPin(failure);
    const promptedDevice = needsPin ? (failure as Failure).device : undefined;
    if (promptedDevice) {
      setDevice(promptedDevice);
    }
    setAsked(needsPin);
    // The first PIN request is a normal step.
    setError(needsPin && !asked ? null : failureText(failure));
    onFailure?.(failure);
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    waiting.current = true;
    setError(null);
    try {
      await request(pin || null, device || null);
      setAsked(false);
      setChoices([]);
      setDevice("");
    } catch (failure) {
      await handleFailure(failure);
    } finally {
      waiting.current = false;
      setPin("");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      {children}
      {choices.length > 0 && (
        <KeyChoiceField
          choices={choices}
          value={device}
          onChange={(value) => {
            setDevice(value);
            setAsked(false);
            setPin("");
            setError(null);
          }}
          disabled={busy}
        />
      )}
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
        <Button type="submit" disabled={busy || (choices.length > 0 && device === "")}>
          {label}
        </Button>
        {choices.length > 0 && !busy && (
          <Button type="button" variant="white" onClick={discover}>
            Refresh Keys
          </Button>
        )}
        {busy && (
          <Button type="button" variant="white" onClick={() => api.cancelRequest()}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
};

export const KeyChoiceField: FC<{
  choices: KeyChoice[];
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
}> = ({ choices, value, onChange, disabled }) => (
  <label className="field-label">
    Security Key
    <select
      className="field"
      value={value}
      onChange={(event) => onChange(event.target.value)}
      disabled={disabled}
      required
    >
      <option value="" disabled>
        Choose a connected key
      </option>
      {choices.map((key) => (
        <option key={key.id} value={key.id}>
          {key.label}
        </option>
      ))}
    </select>
  </label>
);
