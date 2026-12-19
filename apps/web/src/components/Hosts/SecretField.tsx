import type { SecretChange } from "@web/api";
import type { FC } from "react";

type SecretFieldProps = {
  label: string;
  /** Whether the saved host has this secret; its value is never shown. */
  stored: boolean;
  change: SecretChange;
  onChange: (change: SecretChange) => void;
  hint?: string;
  /** Text secrets such as TOTP URIs are not masked. */
  masked?: boolean;
};

/** A secret the form can keep, replace or remove without ever seeing the stored value. */
export const SecretField: FC<SecretFieldProps> = ({
  label,
  stored,
  change,
  onChange,
  hint,
  masked = true,
}) => {
  if (stored && change.action === "keep") {
    return (
      <div className="field-label">
        {label}
        <div className="flex items-center gap-2 text-sm font-normal">
          <span className="flex-1 text-slate-500 dark:text-slate-400">Stored</span>
          <button
            type="button"
            className="text-button"
            onClick={() => onChange({ action: "set", value: "" })}
          >
            Change
          </button>
          <button
            type="button"
            className="text-button"
            onClick={() => onChange({ action: "clear" })}
          >
            Remove
          </button>
        </div>
      </div>
    );
  }
  if (change.action === "clear") {
    return (
      <div className="field-label">
        {label}
        <div className="flex items-center gap-2 text-sm font-normal">
          <span className="flex-1 text-slate-500 dark:text-slate-400">Removed on Save</span>
          <button
            type="button"
            className="text-button"
            onClick={() => onChange({ action: "keep" })}
          >
            Undo
          </button>
        </div>
      </div>
    );
  }
  const value = change.action === "set" ? change.value : "";
  return (
    <label className="field-label">
      {label}
      <input
        className="field"
        type={masked ? "password" : "text"}
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(event) =>
          onChange(
            event.target.value === "" && !stored
              ? { action: "keep" }
              : { action: "set", value: event.target.value }
          )
        }
      />
      {hint && <span className="hint font-normal">{hint}</span>}
    </label>
  );
};
