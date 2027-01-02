import { api, type FoundKey, failureText, type KeyView } from "@web/api";
import { KeyRequest } from "@web/components/Store/KeyRequest";
import { type FC, useState } from "react";

type FindKeysProps = {
  /** The name to store the picked key under. */
  name: string;
  onAdded: (key: KeyView) => void;
};

/** Reads the resident SSH keys from a connected security key and stores the picked one (#35). */
export const FindKeys: FC<FindKeysProps> = ({ name, onAdded }) => {
  const [found, setFound] = useState<FoundKey[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const add = async (key: FoundKey) => {
    setError(null);
    try {
      onAdded(await api.addFoundKey(name.trim(), key.fingerprint));
      setFound(null);
    } catch (failure) {
      setError(failureText(failure));
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <KeyRequest
        request={async (pin, device) => setFound(await api.findKeys(pin, device))}
        label="Find Keys"
        touch="Reading the security key."
      >
        <p className="hint">
          Finds keys made with "ssh-keygen -O resident". For any other key, import its id_*_sk file.
        </p>
      </KeyRequest>
      {found?.length === 0 && (
        <p role="status" className="hint">
          This security key holds no resident SSH key.
        </p>
      )}
      {found && found.length > 0 && (
        <ul aria-label="Found Keys" className="host-list">
          {found.map((key) => (
            <li key={key.fingerprint} className="flex items-center gap-2 px-3 py-2">
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">
                  {key.application}
                  {key.user && ` (${key.user})`}
                </div>
                <div className="mono truncate text-slate-500 dark:text-slate-400">
                  {key.fingerprint}
                </div>
              </div>
              <button
                type="button"
                className="text-button"
                aria-label={`Add ${key.application} ${key.fingerprint}`}
                disabled={name.trim() === ""}
                onClick={() => add(key)}
              >
                Add
              </button>
            </li>
          ))}
        </ul>
      )}
      {found && found.length > 0 && name.trim() === "" && (
        <p className="hint">Give the key a name to add it.</p>
      )}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </div>
  );
};
