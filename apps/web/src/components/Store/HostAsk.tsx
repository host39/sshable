import { type Ask, api } from "@web/api";
import Button from "@web/components/Button/Button";
import { KeyChoiceField } from "@web/components/Store/KeyRequest";
import { type FC, type FormEvent, useState } from "react";

/** A host's sign-in that waits for its security key (#35): a touch, or the PIN the key wants. */
export const HostAsk: FC<{ ask: Ask }> = ({ ask }) => {
  const [pin, setPin] = useState("");
  const [device, setDevice] = useState("");
  const choosing = ask.choices.length > 0;
  const deviceAvailable = ask.choices.some((key) => key.id === device);

  const answer = (event: FormEvent) => {
    event.preventDefault();
    if (choosing && deviceAvailable) {
      api.chooseSignInKey(device);
      setDevice("");
    } else if (ask.pin !== null) {
      api.answerAsk(pin);
      setPin("");
    }
  };

  return (
    <form onSubmit={answer} className="panel" aria-label={`Sign In to ${ask.name}`}>
      <h2 className="text-sm font-semibold">Sign In to {ask.name}</h2>
      {choosing ? (
        <KeyChoiceField
          choices={ask.choices}
          value={deviceAvailable ? device : ""}
          onChange={setDevice}
        />
      ) : ask.pin === null ? (
        <p role="status" className="text-sm font-medium">
          Touch your security key when it blinks.
        </p>
      ) : (
        <>
          <p role="status" className="hint">
            {ask.pin}
          </p>
          <label className="field-label">
            Security Key PIN
            <input
              className="field"
              type="password"
              autoComplete="off"
              // biome-ignore lint/a11y/noAutofocus: the key asked for it just now
              autoFocus
              value={pin}
              onChange={(event) => setPin(event.target.value)}
              required
            />
          </label>
        </>
      )}
      <div className="flex gap-2">
        {(choosing || ask.pin !== null) && (
          <Button type="submit" disabled={choosing && !deviceAvailable}>
            Continue
          </Button>
        )}
        <Button type="button" variant="white" onClick={() => api.refuseAsk()}>
          Cancel
        </Button>
      </div>
    </form>
  );
};
