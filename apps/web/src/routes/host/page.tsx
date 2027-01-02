import {
  api,
  failureText,
  type HostForm,
  type HostKey,
  type HostView,
  type KeyView,
  type SecretChange,
} from "@web/api";
import Button from "@web/components/Button/Button";
import {
  type QuickSecretDraft,
  QuickSecrets,
  secretDrafts,
  secretForms,
} from "@web/components/Hosts/QuickSecrets";
import { SecretField } from "@web/components/Hosts/SecretField";
import { PageTitle } from "@web/components/Layout/PageTitle";
import KeysPage from "@web/routes/keys/page";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, useState } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";

type Note = { text: string; error: boolean };

/** An empty value typed over a stored secret keeps it. */
function settle(change: SecretChange): SecretChange {
  return change.action === "set" && change.value === "" ? { action: "keep" } : change;
}

function needsHostKeyConfirmation(
  host: HostView | undefined,
  pinned: HostKey[],
  password: SecretChange,
  totp: SecretChange,
  key: string | null,
  securityKey: string | null
): boolean {
  if (
    !host ||
    !pinned.some((candidate) => !host.hostKeys.some((item) => item.key === candidate.key))
  ) {
    return false;
  }
  return (
    (host.password && settle(password).action === "keep") ||
    (host.totp && settle(totp).action === "keep") ||
    (host.key !== null && host.key === key) ||
    (host.securityKey !== null && host.securityKey === securityKey)
  );
}

/** Add Host and Edit Host (#16): the fields, the host keys to trust and Test Connection. */
const HostPage: FC = () => {
  const { id } = useParams();
  const { status } = useStatus();
  if (!status) {
    return null;
  }
  const host = id ? status.hosts.find((item) => item.id === id) : undefined;
  if (id && !host) {
    return <Navigate to={path.home} replace />;
  }
  return <HostEditor key={id ?? "new"} host={host} />;
};

/** The keys that can be the passkey, and the chosen one while it is still among them. */
function passkeyChoice(keys: KeyView[], key: string | null, securityKey: string | null) {
  const passkeys = keys.filter((item) => item.kind === "securityKey" && item.id !== key);
  return {
    passkeys,
    chosenSecurityKey: passkeys.find((item) => item.id === securityKey)?.id ?? null,
  };
}

/** What Add Host starts with. */
const BLANK = {
  name: "",
  address: "",
  port: 22,
  user: "",
  key: null,
  securityKey: null,
  hostKeys: [],
};

const HostEditor: FC<{ host?: HostView }> = ({ host }) => {
  const { status, refresh } = useStatus();
  const navigate = useNavigate();
  const saved: Pick<
    HostView,
    "name" | "address" | "port" | "user" | "key" | "securityKey" | "hostKeys"
  > = host ?? BLANK;
  const [name, setName] = useState(saved.name);
  const [address, setAddress] = useState(saved.address);
  const [port, setPort] = useState(String(saved.port));
  const [user, setUser] = useState(saved.user);
  const [password, setPassword] = useState<SecretChange>({ action: "keep" });
  const [totp, setTotp] = useState<SecretChange>({ action: "keep" });
  const [key, setKey] = useState(saved.key);
  const [securityKey, setSecurityKey] = useState(saved.securityKey);
  const [pinned, setPinned] = useState<HostKey[]>(saved.hostKeys);
  const [secrets, setSecrets] = useState<QuickSecretDraft[]>(() => secretDrafts(host));
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<Note | null>(null);
  const [storePassword, setStorePassword] = useState("");
  const [managingKeys, setManagingKeys] = useState(false);
  const keys = status?.keys ?? [];
  // The chosen key can be removed on the Keys page.
  const chosenKey = keys.find((item) => item.id === key)?.id ?? null;
  const { passkeys, chosenSecurityKey } = passkeyChoice(keys, chosenKey, securityKey);
  const title = host ? "Edit Host" : "Add Host";
  const needsConfirmation = needsHostKeyConfirmation(
    host,
    pinned,
    password,
    totp,
    chosenKey,
    chosenSecurityKey
  );

  const form = (): HostForm => ({
    name: name.trim(),
    address: address.trim(),
    port: Number(port),
    user: user.trim(),
    password: settle(password),
    totp: settle(totp),
    key: chosenKey,
    securityKey: chosenSecurityKey,
    secrets: secretForms(secrets),
    hostKeys: pinned.map((item) => item.key),
  });

  const run = async (label: string, action: () => Promise<void>) => {
    setBusy(label);
    setNote(null);
    try {
      await action();
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setBusy(null);
    }
  };

  const save = (event: FormEvent) => {
    event.preventDefault();
    run("save", async () => {
      if (host) {
        const confirmation = needsConfirmation ? storePassword || null : null;
        setStorePassword("");
        await api.editHost(host.id, form(), confirmation);
      } else {
        await api.addHost(form());
      }
      await refresh();
      navigate(path.home);
    });
  };

  const test = () =>
    run("test", async () => {
      const confirmation = needsConfirmation ? storePassword || null : null;
      setStorePassword("");
      await api.testHost(host?.id ?? null, form(), confirmation);
      setNote({ text: "The connection works.", error: false });
    });

  // In place of the form rather than on its own route, so what was typed stays.
  if (managingKeys) {
    return <KeysPage onDone={() => setManagingKeys(false)} />;
  }
  return (
    <section aria-labelledby="host-heading" className="flex flex-col gap-3">
      <PageTitle page={title} />
      <header className="page-header">
        <h1 id="host-heading" className="page-heading">
          {title}
        </h1>
        <Link to={path.home} className="text-button">
          Cancel
        </Link>
      </header>
      <form onSubmit={save} className="flex flex-col gap-3">
        {host && (
          <p className="hint">
            Changing the address, port, or user, or removing a trusted host key, closes the current
            connection when you save.
          </p>
        )}
        <div className="panel">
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
          <label className="field-label">
            Address
            <input
              className="field"
              value={address}
              spellCheck={false}
              placeholder="nas.home or 192.168.1.20"
              onChange={(event) => setAddress(event.target.value)}
              required
            />
          </label>
          <div className="flex gap-3">
            <label className="field-label flex-1">
              User
              <input
                className="field"
                value={user}
                spellCheck={false}
                autoCapitalize="off"
                onChange={(event) => setUser(event.target.value)}
                required
              />
            </label>
            <label className="field-label w-24">
              Port
              <input
                className="field"
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(event) => setPort(event.target.value)}
                required
              />
            </label>
          </div>
        </div>

        <div className="panel">
          <h2 className="text-sm font-semibold">Sign In</h2>
          <SecretField
            label="Password"
            stored={host?.password ?? false}
            change={password}
            onChange={setPassword}
          />
          <SecretField
            label="TOTP Secret"
            stored={host?.totp ?? false}
            change={totp}
            onChange={setTotp}
            masked={false}
            hint="A base32 secret or an otpauth:// link."
          />
          <KeyField
            keys={keys}
            value={chosenKey}
            onChange={setKey}
            onManage={() => setManagingKeys(true)}
          />
          <PasskeyField keys={passkeys} value={chosenSecurityKey} onChange={setSecurityKey} />
        </div>

        {needsConfirmation && (
          <HostKeyConfirmation
            hasPassword={status?.password ?? false}
            password={storePassword}
            onChange={setStorePassword}
          />
        )}
        <QuickSecrets secrets={secrets} onChange={setSecrets} />

        <HostKeys
          address={address.trim()}
          port={Number(port)}
          pinned={pinned}
          onChange={setPinned}
          busy={busy !== null}
        />

        {note && (
          <p role={note.error ? "alert" : "status"} className={note.error ? "error-text" : "hint"}>
            {note.text}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="white" disabled={busy !== null} onClick={test}>
            {busy === "test" ? "Testing" : "Test Connection"}
          </Button>
          <Button type="submit" disabled={busy !== null}>
            {busy === "save" ? "Saving" : "Save"}
          </Button>
        </div>
      </form>
    </section>
  );
};

type KeyFieldProps = {
  keys: KeyView[];
  value: string | null;
  onChange: (id: string | null) => void;
  onManage: () => void;
};

/** The stored key the host signs in with. */
const KeyField: FC<KeyFieldProps> = ({ keys, value, onChange, onManage }) => (
  <>
    <label className="field-label">
      Key
      <select
        className="field"
        value={value ?? ""}
        onChange={(event) => onChange(event.target.value || null)}
      >
        <option value="">No Key</option>
        {keys.map((item) => (
          <option key={item.id} value={item.id}>
            {item.name}
          </option>
        ))}
      </select>
    </label>
    <button type="button" className="text-button self-start" onClick={onManage}>
      Manage Keys
    </button>
  </>
);

type PasskeyFieldProps = Pick<KeyFieldProps, "keys" | "value" | "onChange">;

/** The security key the server asks for on top of the other credentials. */
const PasskeyField: FC<PasskeyFieldProps> = ({ keys, value, onChange }) => (
  <>
    <label className="field-label">
      Passkey
      <select
        className="field"
        value={value ?? ""}
        aria-describedby="passkey-hint"
        onChange={(event) => onChange(event.target.value || null)}
      >
        <option value="">No Passkey</option>
        {keys.map((item) => (
          <option key={item.id} value={item.id}>
            {item.name}
          </option>
        ))}
      </select>
    </label>
    <p id="passkey-hint" className="hint">
      For a server that also asks for a security key. Add the key under Manage Keys first.
    </p>
  </>
);

const HostKeyConfirmation: FC<{
  hasPassword: boolean;
  password: string;
  onChange: (password: string) => void;
}> = ({ hasPassword, password, onChange }) => {
  if (!hasPassword) {
    return (
      <p className="panel text-sm">
        Re-enter the sign-in secrets you want to keep. Clear the SSH key or choose a different one
        before trusting the new host key.
      </p>
    );
  }
  return (
    <div className="panel">
      <label className="field-label">
        Store Password
        <input
          className="field"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(event) => onChange(event.target.value)}
        />
      </label>
      <p className="hint">Confirm to use the stored sign-in credentials with a new host key.</p>
    </div>
  );
};

type HostKeysProps = {
  address: string;
  port: number;
  pinned: HostKey[];
  onChange: (pinned: HostKey[]) => void;
  busy: boolean;
};

/** The host keys to trust: scanned with `ssh-keyscan`, compared and accepted by the person. */
const HostKeys: FC<HostKeysProps> = ({ address, port, pinned, onChange, busy }) => {
  const [offered, setOffered] = useState<HostKey[] | null>(null);
  const [chosen, setChosen] = useState<string[]>([]);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const scan = async () => {
    setScanning(true);
    setError(null);
    try {
      const found = await api.scanHost(address, port);
      const known = new Set(pinned.map((item) => item.key));
      setOffered(found.filter((item) => !known.has(item.key)));
      setChosen([]);
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setScanning(false);
    }
  };

  const trust = () => {
    const accepted = (offered ?? []).filter((item) => chosen.includes(item.key));
    onChange([...pinned, ...accepted]);
    setOffered(null);
  };

  return (
    <div className="panel">
      <h2 className="text-sm font-semibold">Host Keys</h2>
      {pinned.length === 0 ? (
        <p className="hint">
          No host key is trusted yet. Scan the host and compare the fingerprints with the server's
          before trusting one.
        </p>
      ) : (
        <ul className="flex flex-col gap-1">
          {pinned.map((item) => (
            <li key={item.key} className="flex items-center gap-2">
              <span className="mono flex-1">{item.fingerprint}</span>
              <button
                type="button"
                className="text-button"
                aria-label={`Stop trusting ${item.fingerprint}`}
                onClick={() => onChange(pinned.filter((other) => other.key !== item.key))}
              >
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {offered && (
        <fieldset className="flex flex-col gap-2">
          <legend className="hint">The host offered:</legend>
          {offered.length === 0 && <p className="hint">No new keys.</p>}
          {offered.map((item) => (
            <label key={item.key} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={chosen.includes(item.key)}
                onChange={(event) =>
                  setChosen(
                    event.target.checked
                      ? [...chosen, item.key]
                      : chosen.filter((other) => other !== item.key)
                  )
                }
              />
              <span className="mono">{item.fingerprint}</span>
            </label>
          ))}
          {offered.length > 0 && (
            <Button variant="white" disabled={chosen.length === 0} onClick={trust}>
              Trust Selected
            </Button>
          )}
        </fieldset>
      )}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <Button variant="white" disabled={busy || scanning || address === ""} onClick={scan}>
        {scanning ? "Scanning" : "Scan Host Keys"}
      </Button>
    </div>
  );
};

export default HostPage;
