import { disable, enable, isEnabled } from "@tauri-apps/plugin-autostart";
import {
  api,
  failureText,
  type SettingsView,
  type Status,
  type TriggerAvailability,
  type WhileLocked,
  wantsPin,
} from "@web/api";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { CredentialConfirmation } from "@web/components/Store/CredentialConfirmation";
import { KeyRequest } from "@web/components/Store/KeyRequest";
import { RecoveryKey } from "@web/components/Store/RecoveryKey";
import { RotateKey } from "@web/components/Store/RotateKey";
import { log } from "@web/logging";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

type Note = { text: string; error: boolean };

/** Per machine settings, the store's password and moving the store to another computer. */
const SettingsPage: FC = () => {
  const { status } = useStatus();
  const [form, setForm] = useState<SettingsView | null>(null);
  const [login, setLogin] = useState(false);

  useEffect(() => {
    api
      .settings()
      .then(setForm, (error) => log("warn", "web.settings.load.failed", { error: String(error) }));
    isEnabled().then(setLogin, (error) =>
      log("warn", "web.autostart.read.failed", { error: String(error) })
    );
  }, []);

  return (
    <section aria-labelledby="settings-heading" className="flex flex-col gap-3">
      <PageTitle page="Settings" />
      <header className="page-header">
        <h1 id="settings-heading" className="page-heading">
          Settings
        </h1>
        <Link to={path.home} className="text-button">
          Done
        </Link>
      </header>
      {form && (
        <Preferences initial={form} onSaved={setForm} triggers={status?.lockTriggers ?? null} />
      )}
      <section className="settings-section" aria-labelledby="desktop-settings-heading">
        <h2 id="desktop-settings-heading">Desktop</h2>
        <StartAtLogin enabled={login} onChange={setLogin} />
      </section>
      <section className="settings-section" aria-labelledby="store-settings-heading">
        <h2 id="store-settings-heading">Store</h2>
        <SecurityKeys />
        {status?.password === false ? <SetPassword /> : <ChangePassword />}
        <RecoveryKey />
        <RotateKey />
        <MoveStore />
      </section>
    </section>
  );
};

const Message: FC<{ note: Note | null }> = ({ note }) =>
  note && (
    <p role={note.error ? "alert" : "status"} className={note.error ? "error-text" : "hint"}>
      {note.text}
    </p>
  );

const Panel: FC<{ title: string; children: ReactNode }> = ({ title, children }) => (
  <div className="panel">
    <h2 className="text-sm font-semibold">{title}</h2>
    {children}
  </div>
);

type PreferencesProps = {
  initial: SettingsView;
  onSaved: (view: SettingsView) => void;
  triggers: Status["lockTriggers"];
};

const triggerLabels: Record<TriggerAvailability, string> = {
  checking: "Checking…",
  unavailable: "Unavailable",
  desktopDependent: "Depends on your desktop",
  available: "Available",
};

/** Connections and quick secrets: two panels, each Save sends both. */
const Preferences: FC<PreferencesProps> = ({ initial, onSaved, triggers }) => {
  const [controlPath, setControlPath] = useState(initial.controlPath);
  const [whileLocked, setWhileLocked] = useState<WhileLocked>(initial.whileLocked);
  const [idle, setIdle] = useState(String(initial.idleLockMinutes));
  const [pick, setPick] = useState(initial.shortcuts.pick);
  const [repeat, setRepeat] = useState(initial.shortcuts.repeat);
  const [seconds, setSeconds] = useState(String(initial.clipboardSeconds));
  const [saved, setSaved] = useState<{ panel: string; note: Note } | null>(null);

  const save = (panel: string) => async (event: FormEvent) => {
    event.preventDefault();
    setSaved(null);
    try {
      await api.saveSettings({
        controlPath: controlPath.trim(),
        whileLocked,
        idleLockMinutes: Number(idle),
        shortcuts: { pick: pick.trim(), repeat: repeat.trim() },
        clipboardSeconds: Number(seconds),
      });
      const updated = await api.settings();
      setControlPath(updated.controlPath);
      onSaved(updated);
      setSaved({ panel, note: { text: "Saved.", error: false } });
    } catch (failure) {
      setSaved({ panel, note: { text: failureText(failure), error: true } });
    }
  };
  const note = (panel: string) => (saved?.panel === panel ? saved.note : null);

  return (
    <>
      <form onSubmit={save("connections")}>
        <Panel title="Connections">
          <label className="field-label">
            Control Path
            <input
              className="field mono"
              value={controlPath}
              spellCheck={false}
              onChange={(event) => setControlPath(event.target.value)}
              required
            />
            <span className="hint font-normal">
              A filename such as %h.socket goes in ~/.ssh/sockets. Use %p or %r when hosts share an
              address. Reconnect a host to use its new path.
            </span>
          </label>
          <Message note={note("connections")} />
          <Button type="submit" className="self-start">
            Save
          </Button>
        </Panel>
      </form>
      <form onSubmit={save("locking")}>
        <Panel title="Locking">
          <label className="field-label">
            When Locked
            <select
              className="field"
              value={whileLocked}
              onChange={(event) => setWhileLocked(event.target.value as WhileLocked)}
            >
              <option value="keepOpen">Keep Connections Open</option>
              <option value="closeAll">Close Connections</option>
            </select>
          </label>
          <label className="field-label">
            Lock After Idle (Minutes)
            <input
              className="field"
              type="number"
              min={0}
              max={1440}
              value={idle}
              onChange={(event) => setIdle(event.target.value)}
              required
            />
            <span className="hint font-normal">0 never locks on idle.</span>
          </label>
          {triggers && (
            <dl className="hint grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
              <dt>Sleep</dt>
              <dd>{triggerLabels[triggers.sleep]}</dd>
              <dt>Screen lock</dt>
              <dd>{triggerLabels[triggers.screenLock]}</dd>
              <dt>Idle</dt>
              <dd>{triggerLabels[triggers.idle]}</dd>
            </dl>
          )}
          <Message note={note("locking")} />
          <Button type="submit" className="self-start">
            Save
          </Button>
        </Panel>
      </form>
      <form onSubmit={save("quick")}>
        <Panel title="Shortcuts and Clipboard">
          <div className="flex gap-3">
            <label className="field-label flex-1">
              Pick Shortcut
              <input
                className="field"
                value={pick}
                spellCheck={false}
                onChange={(event) => setPick(event.target.value)}
                required
              />
            </label>
            <label className="field-label flex-1">
              Repeat Shortcut
              <input
                className="field"
                value={repeat}
                spellCheck={false}
                onChange={(event) => setRepeat(event.target.value)}
                required
              />
            </label>
          </div>
          <span className="hint">
            Pick opens the list of the connected hosts' quick secrets; Repeat copies the last one
            again. Write keys like Ctrl+Alt+K.
          </span>
          {initial.shortcutNote && <p className="hint">{initial.shortcutNote}</p>}
          <label className="field-label">
            Clear Clipboard After (Seconds)
            <input
              className="field"
              type="number"
              min={5}
              max={600}
              value={seconds}
              onChange={(event) => setSeconds(event.target.value)}
              required
            />
            <span className="hint font-normal">
              Only while the clipboard still holds the secret.
            </span>
          </label>
          <Message note={note("quick")} />
          <Button type="submit" className="self-start">
            Save
          </Button>
        </Panel>
      </form>
    </>
  );
};

const StartAtLogin: FC<{ enabled: boolean; onChange: (enabled: boolean) => void }> = ({
  enabled,
  onChange,
}) => {
  const [error, setError] = useState<string | null>(null);

  const change = async (next: boolean) => {
    setError(null);
    try {
      await (next ? enable() : disable());
      onChange(next);
    } catch (failure) {
      setError(failureText(failure));
    }
  };

  return (
    <div className="panel">
      <label className="flex items-center gap-2 text-sm font-medium">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(event) => change(event.target.checked)}
        />
        Start at Login
      </label>
      <span className="hint">Starts as an icon, without the window.</span>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </div>
  );
};

/** The security keys that open the store (#15). */
const SecurityKeys: FC = () => {
  const { status, refresh } = useStatus();
  const [verified, setVerified] = useState(false);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [confirming, setConfirming] = useState<string | null>(null);
  const [note, setNote] = useState<Note | null>(null);
  const keys = status?.securityKeys ?? [];

  const add = async (pin: string | null, device: string | null) => {
    setNote(null);
    await api.addSecurityKey(name.trim(), status?.password ? password : null, pin, device);
    setNote({ text: `${name.trim()} now unlocks the store.`, error: false });
    setVerified(false);
    setName("");
    setPassword("");
    await refresh();
  };

  const remove = async (id: string) => {
    setConfirming(null);
    try {
      await api.removeSecurityKey(id);
      setNote({
        text: "Removed. If you lost it, rotate the store key too: older copies still open with it.",
        error: false,
      });
      await refresh();
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    }
  };

  return (
    <Panel title="Security Keys">
      <p className="hint">
        Unlock the store by touching a FIDO2 key. Add a second one in case the first is lost.
      </p>
      {keys.length > 0 && (
        <ul aria-label="Security Keys" className="host-list">
          {keys.map((key) => (
            <li key={key.id} className="flex items-center gap-2 px-3 py-2">
              <span className="min-w-0 flex-1 truncate text-sm font-medium">{key.name}</span>
              <button
                type="button"
                className="text-button"
                aria-label={`Remove ${key.name}${confirming === key.id ? " for good" : ""}`}
                onClick={() => (confirming === key.id ? remove(key.id) : setConfirming(key.id))}
              >
                {confirming === key.id ? "Remove for Good" : "Remove"}
              </button>
            </li>
          ))}
        </ul>
      )}
      {status?.password === false && !verified ? (
        <CredentialConfirmation change="enrollKey" onConfirmed={() => setVerified(true)} />
      ) : (
        <KeyRequest
          request={add}
          onFailure={(failure) => {
            if (status?.password === false && !wantsPin(failure)) {
              setVerified(false);
              setNote({ text: failureText(failure), error: true });
            }
          }}
          label="Add Security Key"
          touch="Touch your security key each time it blinks, three times in all."
        >
          {verified && <p className="hint">Connect the security key you want to add.</p>}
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
          {status?.password && (
            <PasswordField label="Store Password" value={password} onChange={setPassword} />
          )}
        </KeyRequest>
      )}
      <Message note={note} />
    </Panel>
  );
};

/** For a store that opens only with security keys. */
const SetPassword: FC = () => {
  const { refresh } = useStatus();
  const [verified, setVerified] = useState(false);
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const set = async (event: FormEvent) => {
    event.preventDefault();
    if (next !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.setPassword(next);
      await refresh();
    } catch (failure) {
      setVerified(false);
      setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title="Set Password">
      <p className="hint">This store opens only with its security keys.</p>
      {!verified && (
        <CredentialConfirmation change="addPassword" onConfirmed={() => setVerified(true)} />
      )}
      <form onSubmit={set} className="flex flex-col gap-3">
        <PasswordField label="New Password" value={next} onChange={setNext} fresh />
        <PasswordField label="Confirm New Password" value={confirm} onChange={setConfirm} fresh />
        <Message note={error ? { text: error, error: true } : null} />
        <Button type="submit" className="self-start" disabled={busy || !verified}>
          {busy ? "Setting" : "Set Password"}
        </Button>
      </form>
    </Panel>
  );
};

type PasswordFieldProps = {
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** A password being chosen, not the current one. */
  fresh?: boolean;
};

const PasswordField: FC<PasswordFieldProps> = ({ label, value, onChange, fresh }) => (
  <label className="field-label">
    {label}
    <input
      className="field"
      type="password"
      autoComplete={fresh ? "new-password" : "current-password"}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      required
    />
  </label>
);

const ChangePassword: FC = () => {
  const { status, refresh } = useStatus();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);

  const change = async (event: FormEvent) => {
    event.preventDefault();
    if (next !== confirm) {
      setNote({ text: "The new passwords do not match.", error: true });
      return;
    }
    setBusy(true);
    setNote(null);
    try {
      await api.changePassword(current, next);
      setCurrent("");
      setNext("");
      setConfirm("");
      setNote({
        text: "Changed. If someone learned the old one, rotate the store key too: older copies keep it.",
        error: false,
      });
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setNote(null);
    try {
      await api.removePassword(current);
      await refresh();
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={change}>
      <Panel title="Change Password">
        <PasswordField label="Current Password" value={current} onChange={setCurrent} />
        <PasswordField label="New Password" value={next} onChange={setNext} fresh />
        <PasswordField label="Confirm New Password" value={confirm} onChange={setConfirm} fresh />
        <Message note={note} />
        <Button type="submit" className="self-start" disabled={busy}>
          {busy ? "Changing" : "Change Password"}
        </Button>
        {(status?.securityKeys.length ?? 0) >= 2 && (
          <>
            <p className="hint">
              With two security keys the password can go. Fill in only the current one.
            </p>
            <Button
              variant="white"
              className="self-start"
              disabled={busy || current === ""}
              onClick={remove}
            >
              Remove Password
            </Button>
          </>
        )}
      </Panel>
    </form>
  );
};

const MoveStore: FC = () => {
  const { status, refresh } = useStatus();
  const navigate = useNavigate();
  const [confirming, setConfirming] = useState(false);
  const [note, setNote] = useState<Note | null>(null);

  const exportStore = async () => {
    setNote(null);
    try {
      if (await api.exportStore()) {
        setNote({
          text: "Exported. The copy is a separate store from now on: nothing syncs.",
          error: false,
        });
      }
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    }
  };

  const openStore = async () => {
    setNote(null);
    try {
      if (await api.openStore()) {
        await refresh();
        navigate(path.home);
      }
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setConfirming(false);
    }
  };

  return (
    <Panel title="Store">
      <span className="mono text-slate-500 dark:text-slate-400">{status?.path}</span>
      <p className="hint">
        Export a copy to use the same hosts on another computer. It opens with the same password and
        security keys.
      </p>
      <Button variant="white" className="self-start" onClick={exportStore}>
        Export Store
      </Button>
      {confirming ? (
        <>
          <p className="hint">Every host of this store is turned off first.</p>
          <div className="flex gap-2">
            <Button variant="red" onClick={openStore}>
              Choose Store File
            </Button>
            <Button variant="white" onClick={() => setConfirming(false)}>
              Cancel
            </Button>
          </div>
        </>
      ) : (
        <Button variant="white" className="self-start" onClick={() => setConfirming(true)}>
          Open Another Store
        </Button>
      )}
      <Message note={note} />
    </Panel>
  );
};

export default SettingsPage;
