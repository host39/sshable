import { disable, enable, isEnabled } from "@tauri-apps/plugin-autostart";
import { api, failureText, type SettingsView, type WhileLocked } from "@web/api";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { log } from "@web/logging";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

type Note = { text: string; error: boolean };

/** Per machine settings, the store's password and moving the store to another computer. */
const SettingsPage: FC = () => {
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
      {form && <Preferences initial={form} onSaved={setForm} />}
      <StartAtLogin enabled={login} onChange={setLogin} />
      <Link
        to={path.keys}
        className="panel text-sm font-medium hover:bg-gray-50 dark:hover:bg-gray-700"
      >
        Keys
      </Link>
      <ChangePassword />
      <MoveStore />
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

type PreferencesProps = { initial: SettingsView; onSaved: (view: SettingsView) => void };

/** Connections and quick secrets: two panels, each Save sends both. */
const Preferences: FC<PreferencesProps> = ({ initial, onSaved }) => {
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
      onSaved(await api.settings());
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
              Where the sockets go. Hosts already on keep theirs until turned off.
            </span>
          </label>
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
          <Message note={note("connections")} />
          <Button type="submit" className="self-start">
            Save
          </Button>
        </Panel>
      </form>
      <form onSubmit={save("quick")}>
        <Panel title="Quick Secrets">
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
      <span className="hint">Starts in the tray, without the window.</span>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </div>
  );
};

const ChangePassword: FC = () => {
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
        text: "Changed. Copies of the store made before keep the old password.",
        error: false,
      });
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={change}>
      <Panel title="Change Password">
        {(
          [
            ["Current Password", current, setCurrent, "current-password"],
            ["New Password", next, setNext, "new-password"],
            ["Confirm New Password", confirm, setConfirm, "new-password"],
          ] as const
        ).map(([label, value, set, complete]) => (
          <label key={label} className="field-label">
            {label}
            <input
              className="field"
              type="password"
              autoComplete={complete}
              value={value}
              onChange={(event) => set(event.target.value)}
              required
            />
          </label>
        ))}
        <Message note={note} />
        <Button type="submit" className="self-start" disabled={busy}>
          {busy ? "Changing" : "Change Password"}
        </Button>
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
        Export a copy to use the same hosts on another computer. It opens with the same password.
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
