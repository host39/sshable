import { api, failureText, type KeyView } from "@web/api";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { FindKeys } from "@web/components/Store/FindKeys";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";
import { Link } from "react-router-dom";

type Kind = "generate" | "import" | "device" | "pkcs11";

const KIND_LABELS: Record<KeyView["kind"], string> = {
  file: "Key File",
  securityKey: "Security Key",
  pkcs11: "PKCS#11 Token",
};

type KeysPageProps = {
  /** Set when a host form opened this page: Done goes back to the form. */
  onDone?: () => void;
};

/** The stored keys (#16): hosts pick one each. Generate, import a file or name a token key. */
const KeysPage: FC<KeysPageProps> = ({ onDone }) => {
  const { status, refresh } = useStatus();
  const [kind, setKind] = useState<Kind>("generate");
  const [name, setName] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [provider, setProvider] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [added, setAdded] = useState<KeyView | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const keys = status?.keys ?? [];

  const add = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setAdded(null);
    try {
      let key: KeyView | null;
      if (kind === "import") {
        key = await api.importKey(name.trim(), passphrase === "" ? null : passphrase);
      } else if (kind === "pkcs11") {
        key = await api.addKey({
          type: "pkcs11",
          name: name.trim(),
          provider: provider.trim(),
          public: publicKey.trim(),
          pin: pin === "" ? null : pin,
        });
      } else {
        key = await api.addKey({ type: "generate", name: name.trim() });
      }
      if (key) {
        setAdded(key);
        setName("");
        setPassphrase("");
        setPin("");
      }
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: string) => {
    setConfirming(null);
    setError(null);
    try {
      await api.removeKey(id);
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    }
  };

  return (
    <section aria-labelledby="keys-heading" className="flex flex-col gap-3">
      <PageTitle page="Keys" />
      <header className="page-header">
        <h1 id="keys-heading" className="page-heading">
          Keys
        </h1>
        {onDone ? (
          <button type="button" className="text-button" onClick={onDone}>
            Done
          </button>
        ) : (
          <Link to={path.home} className="text-button">
            Done
          </Link>
        )}
      </header>
      <ul aria-label="Keys" className="host-list">
        {keys.length === 0 ? (
          <li className="px-4 py-6 text-center text-sm text-gray-500">No Keys Yet</li>
        ) : (
          keys.map((key) => (
            <li key={key.id} className="flex flex-col gap-1 px-3 py-2">
              <div className="flex items-center gap-2">
                <span className="flex-1 font-medium">{key.name}</span>
                <span className="hint">{KIND_LABELS[key.kind]}</span>
                <button
                  type="button"
                  className="text-button"
                  aria-label={`Remove ${key.name}${confirming === key.id ? " for good" : ""}`}
                  onClick={() => (confirming === key.id ? remove(key.id) : setConfirming(key.id))}
                >
                  {confirming === key.id ? "Remove for Good" : "Remove"}
                </button>
              </div>
              <span className="mono text-slate-500 dark:text-slate-400">{key.fingerprint}</span>
            </li>
          ))
        )}
      </ul>

      <div className="panel">
        <h2 className="text-sm font-semibold">Add Key</h2>
        <fieldset className="flex flex-wrap gap-x-3 gap-y-1 text-sm">
          <legend className="sr-only">Kind</legend>
          {(
            [
              ["generate", "Generate"],
              ["import", "Import File"],
              ["device", "Security Key"],
              ["pkcs11", "PKCS#11 Token"],
            ] as const
          ).map(([value, label]) => (
            <label key={value} className="flex items-center gap-1">
              <input
                type="radio"
                name="kind"
                checked={kind === value}
                onChange={() => setKind(value)}
              />
              {label}
            </label>
          ))}
        </fieldset>
        <form
          // Enter in the name field does nothing there: FindKeys adds the picked key itself.
          onSubmit={kind === "device" ? (event) => event.preventDefault() : add}
          className="flex flex-col gap-3"
        >
          <label className="field-label">
            Name
            <input
              className="field"
              value={name}
              maxLength={64}
              onChange={(event) => setName(event.target.value)}
              required
            />
          </label>
          {kind === "import" && (
            <label className="field-label">
              Passphrase
              <input
                className="field"
                type="password"
                autoComplete="off"
                value={passphrase}
                onChange={(event) => setPassphrase(event.target.value)}
              />
              <span className="hint font-normal">Leave empty for a key without one.</span>
            </label>
          )}
          {kind === "pkcs11" && (
            <>
              <label className="field-label">
                Provider Library
                <input
                  className="field"
                  value={provider}
                  spellCheck={false}
                  placeholder="/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"
                  onChange={(event) => setProvider(event.target.value)}
                  required
                />
              </label>
              <label className="field-label">
                Public Key
                <input
                  className="field"
                  value={publicKey}
                  spellCheck={false}
                  placeholder="ecdsa-sha2-nistp256 AAAA..."
                  onChange={(event) => setPublicKey(event.target.value)}
                  required
                />
              </label>
              <label className="field-label">
                PIN
                <input
                  className="field"
                  type="password"
                  autoComplete="off"
                  value={pin}
                  onChange={(event) => setPin(event.target.value)}
                />
              </label>
            </>
          )}
          {error && (
            <p role="alert" className="error-text">
              {error}
            </p>
          )}
          {kind !== "device" && (
            <Button type="submit" disabled={busy}>
              {kind === "import" ? "Choose File" : kind === "generate" ? "Generate" : "Add"}
            </Button>
          )}
        </form>
        {kind === "device" && (
          <FindKeys
            name={name}
            onAdded={(key) => {
              setAdded(key);
              setName("");
              refresh();
            }}
          />
        )}
      </div>

      {added && (
        <div className="panel" role="status">
          <h2 className="text-sm font-semibold">{added.name} Added</h2>
          <label className="field-label">
            Public Key
            <textarea
              className="field mono"
              readOnly
              rows={3}
              value={added.public}
              onFocus={(event) => event.target.select()}
            />
            <span className="hint font-normal">Add it to the server's ~/.ssh/authorized_keys.</span>
          </label>
        </div>
      )}
    </section>
  );
};

export default KeysPage;
