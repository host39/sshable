import type { HostForm, HostView } from "@web/api";
import Button from "@web/components/Button/Button";
import type { FC } from "react";

/** A quick secret in the form: `id` names a stored one, and `value` `null` keeps its value. */
export type QuickSecretDraft = {
  /** Stable while the form is open, for React. */
  key: string;
  id: string | null;
  name: string;
  value: string | null;
};

/** The saved host's quick secrets as drafts, every value kept. */
export function secretDrafts(host?: HostView): QuickSecretDraft[] {
  return (host?.secrets ?? []).map((secret) => ({
    key: secret.id,
    id: secret.id,
    name: secret.name,
    value: null,
  }));
}

/** The drafts as the host form sends them: a stored secret with nothing typed over it is kept. */
export function secretForms(drafts: QuickSecretDraft[]): HostForm["secrets"] {
  return drafts.map((draft) => ({
    id: draft.id,
    name: draft.name.trim(),
    value: draft.id !== null && draft.value === "" ? null : draft.value,
  }));
}

type QuickSecretsProps = {
  secrets: QuickSecretDraft[];
  onChange: (secrets: QuickSecretDraft[]) => void;
};

/**
 * The host's quick secrets (#26): extra named secrets the pick shortcut copies while the host is
 * connected. Stored values are never shown; Change types a new one.
 */
export const QuickSecrets: FC<QuickSecretsProps> = ({ secrets, onChange }) => {
  const update = (key: string, change: Partial<QuickSecretDraft>) =>
    onChange(secrets.map((secret) => (secret.key === key ? { ...secret, ...change } : secret)));

  const add = () =>
    onChange([...secrets, { key: crypto.randomUUID(), id: null, name: "", value: "" }]);

  return (
    <div className="panel">
      <h2 className="text-sm font-semibold">Quick Secrets</h2>
      <p className="hint">
        Other secrets for this machine, such as the root password. While the host is connected, the
        pick shortcut copies one to the clipboard.
      </p>
      {secrets.map((secret) => (
        <fieldset key={secret.key} className="flex flex-col gap-2">
          <div className="flex items-end gap-2">
            <label className="field-label flex-1">
              Name
              <input
                className="field"
                value={secret.name}
                maxLength={64}
                placeholder="Root Password"
                onChange={(event) => update(secret.key, { name: event.target.value })}
                required
              />
            </label>
            <button
              type="button"
              className="text-button"
              aria-label={`Remove ${secret.name || "quick secret"}`}
              onClick={() => onChange(secrets.filter((other) => other.key !== secret.key))}
            >
              Remove
            </button>
          </div>
          {secret.value === null ? (
            <div className="flex items-center gap-2 text-sm">
              <span className="flex-1 text-slate-500 dark:text-slate-400">Stored</span>
              <button
                type="button"
                className="text-button"
                onClick={() => update(secret.key, { value: "" })}
              >
                Change
              </button>
            </div>
          ) : (
            <label className="field-label">
              Secret
              <input
                className="field"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={secret.value}
                onChange={(event) => update(secret.key, { value: event.target.value })}
                required={secret.id === null}
              />
            </label>
          )}
        </fieldset>
      ))}
      <Button variant="white" className="self-start" onClick={add}>
        Add Quick Secret
      </Button>
    </div>
  );
};
