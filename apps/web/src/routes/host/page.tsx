import {
  type Ask,
  api,
  failureText,
  type HostForm,
  type HostKey,
  type HostKeyScope,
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
import { WorkspaceDialog } from "@web/components/Layout/WorkspaceDialog";
import { CredentialConfirmation } from "@web/components/Store/CredentialConfirmation";
import { HostAsk } from "@web/components/Store/HostAsk";
import KeysPage from "@web/routes/keys/page";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import {
  type FC,
  type FormEvent,
  type PropsWithChildren,
  useEffect,
  useRef,
  useState,
} from "react";
import { Navigate, useNavigate, useParams } from "react-router-dom";

const STEPS = ["Connection", "Verify Host", "Sign In"] as const;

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
  const detailsForm = useRef<HTMLFormElement>(null);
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
  const [verifiedScope, setVerifiedScope] = useState<string | null>(null);
  const [managingKeys, setManagingKeys] = useState(false);
  const [step, setStep] = useState(0);
  const [discard, setDiscard] = useState(false);
  const stepHeading = useRef<HTMLHeadingElement>(null);
  const editing = Boolean(host);
  const lastStep = step === STEPS.length - 1;
  const ask = status?.ask;
  const keys = status?.keys ?? [];
  // The chosen key can be removed on the Keys page.
  const chosenKey = keys.find((item) => item.id === key)?.id ?? null;
  const { passkeys, chosenSecurityKey } = passkeyChoice(keys, chosenKey, securityKey);
  const title = host ? "Edit Host" : "Add Host";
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

  const [initialDraft] = useState(() => JSON.stringify(form()));
  const goHome = () => navigate(path.home, { replace: true });
  const dismiss = () => {
    if (busy) return;
    if (managingKeys) {
      setManagingKeys(false);
    } else if (discard) {
      setDiscard(false);
    } else if (JSON.stringify(form()) === initialDraft) {
      goHome();
    } else {
      setDiscard(true);
    }
  };
  const changeStep = (next: number) => {
    setStep(next);
    requestAnimationFrame(() => stepHeading.current?.focus());
  };

  const scope = getHostKeyScope(host, pinned, form());
  const scopeKey = JSON.stringify(scope);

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
    if (busy) return;
    if (!editing && !lastStep) {
      changeStep(step + 1);
      return;
    }
    run("save", async () => {
      if (host) {
        const confirmation = scope ? storePassword || null : null;
        setStorePassword("");
        setVerifiedScope(null);
        await api.editHost(host.id, form(), confirmation);
      } else {
        await api.addHost(form());
      }
      await refresh();
      goHome();
    });
  };

  const test = () => {
    if (!detailsForm.current?.reportValidity()) {
      return;
    }
    run("test", async () => {
      const confirmation = scope ? storePassword || null : null;
      setStorePassword("");
      setVerifiedScope(null);
      await api.testHost(host?.id ?? null, form(), confirmation);
      setNote({ text: "The connection works.", error: false });
    });
  };

  return (
    <EditorFrame
      title={title}
      editing={editing}
      step={step}
      busy={busy}
      discard={discard}
      managingKeys={managingKeys}
      ask={ask}
      pins={pinned.length}
      onDismiss={dismiss}
      onDiscard={goHome}
      onKeepEditing={() => {
        setDiscard(false);
        requestAnimationFrame(() => stepHeading.current?.focus());
      }}
      onDoneWithKeys={() => {
        setManagingKeys(false);
        requestAnimationFrame(() => stepHeading.current?.focus());
      }}
      onBack={() => changeStep(step - 1)}
      onTest={test}
    >
      <h2 className="sr-only" ref={stepHeading} tabIndex={-1}>
        {editing ? "Host settings" : STEPS[step]}
      </h2>
      <form
        id="host-details-form"
        ref={detailsForm}
        onSubmit={save}
        className="flex flex-col gap-3"
      >
        {host && (
          <p className="hint">
            Changing the address, port, or user, or removing a trusted host key, closes the current
            connection when you save.
          </p>
        )}
        <div hidden={!editing && step !== 0}>
          <div className="panel">
            <label className="field-label">
              Name
              <input
                className="field"
                value={name}
                data-dialog-focus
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
                onChange={(event) => {
                  setAddress(event.target.value);
                  setPinned(saved.hostKeys);
                }}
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
                  onChange={(event) => {
                    setPort(event.target.value);
                    setPinned(saved.hostKeys);
                  }}
                  required
                />
              </label>
            </div>
          </div>
        </div>
        <div hidden={!editing && step !== 1}>
          <HostKeys
            key={JSON.stringify([address.trim(), port])}
            address={address.trim()}
            port={Number(port)}
            pinned={pinned}
            onChange={setPinned}
            busy={busy !== null}
          />

          {!editing && pinned.length === 0 && (
            <p className="hint mt-2">You can verify later. The host will be saved disconnected.</p>
          )}
        </div>
        <div className="flex flex-col gap-3" hidden={!editing && !lastStep}>
          <div className="panel">
            <h2 className="text-sm font-semibold">Sign-In Options</h2>
            <OptionalSecret
              label="Password"
              stored={host?.password}
              change={password}
              onChange={setPassword}
            />
            <OptionalField label="Choose SSH Key" active={chosenKey !== null}>
              <KeyField
                keys={keys}
                value={chosenKey}
                onChange={setKey}
                onManage={() => setManagingKeys(true)}
              />
            </OptionalField>
            <OptionalField label="Add Passkey" active={chosenSecurityKey !== null}>
              <PasskeyField
                keys={passkeys}
                value={chosenSecurityKey}
                onChange={setSecurityKey}
                onManage={() => setManagingKeys(true)}
              />
            </OptionalField>
            <OptionalSecret
              label="TOTP Secret"
              stored={host?.totp}
              change={totp}
              onChange={setTotp}
              hint="A base32 secret or an otpauth:// link."
            />
          </div>

          <QuickSecrets secrets={secrets} onChange={setSecrets} />
        </div>

        <HostKeyConfirmation
          scope={scope}
          hasPassword={Boolean(status?.password)}
          password={storePassword}
          onChange={setStorePassword}
        />
      </form>

      <HostKeySecurityConfirmation
        scope={scope}
        scopeKey={scopeKey}
        hasSecurityKey={Boolean(status?.securityKeys.length)}
        verified={scopeKey === verifiedScope}
        onConfirmed={() => {
          setStorePassword("");
          setVerifiedScope(scopeKey);
        }}
      />
      {note && (
        <p role={note.error ? "alert" : "status"} className={note.error ? "error-text" : "hint"}>
          {note.text}
        </p>
      )}
    </EditorFrame>
  );
};

type EditorFrameProps = PropsWithChildren<{
  title: string;
  editing: boolean;
  step: number;
  busy: string | null;
  discard: boolean;
  managingKeys: boolean;
  ask: Ask | null | undefined;
  pins: number;
  onDismiss: () => void;
  onDiscard: () => void;
  onKeepEditing: () => void;
  onDoneWithKeys: () => void;
  onBack: () => void;
  onTest: () => void;
}>;

function EditorFrame({
  title,
  editing,
  step,
  busy,
  discard,
  managingKeys,
  ask,
  pins,
  onDismiss,
  onDiscard,
  onKeepEditing,
  onDoneWithKeys,
  onBack,
  onTest,
  children,
}: EditorFrameProps) {
  const keepEditing = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (discard) keepEditing.current?.focus();
  }, [discard]);
  const hideEditor = discard || managingKeys;
  const saving = editing || step === STEPS.length - 1;
  return (
    <WorkspaceDialog title={title} onDismiss={onDismiss}>
      <PageTitle page={title} />
      <header className="dialog-header">
        <h1 className="page-heading">{managingKeys ? "Manage Credentials" : title}</h1>
        <button type="button" className="text-button" disabled={busy !== null} onClick={onDismiss}>
          {managingKeys ? "Back to Host" : "Cancel"}
        </button>
      </header>
      {!editing && !hideEditor && <WizardProgress step={step} />}
      {ask && (
        <div className="dialog-prompt">
          <HostAsk key={ask.name} ask={ask} />
        </div>
      )}
      <div className="dialog-scroll">
        {discard && (
          <section className="panel" aria-label="Discard changes">
            <p>Discard your unsaved changes?</p>
            <div className="flex flex-wrap gap-2">
              <Button variant="red" onClick={onDiscard}>
                Discard Changes
              </Button>
              <Button ref={keepEditing} variant="white" onClick={onKeepEditing}>
                Keep Editing
              </Button>
            </div>
          </section>
        )}
        {managingKeys && <KeysPage onDone={onDoneWithKeys} />}
        <div hidden={hideEditor}>{children}</div>
      </div>
      {!hideEditor && (
        <footer className="dialog-footer">
          {!editing && step > 0 && (
            <Button variant="white" disabled={busy !== null} onClick={onBack}>
              Back
            </Button>
          )}
          {saving && (
            <Button variant="white" disabled={busy !== null || pins === 0} onClick={onTest}>
              {busy === "test" ? "Testing…" : "Test Connection"}
            </Button>
          )}
          <Button type="submit" form="host-details-form" disabled={busy !== null}>
            {editorAction(saving, busy, step, pins)}
          </Button>
        </footer>
      )}
    </WorkspaceDialog>
  );
}

function WizardProgress({ step }: { step: number }) {
  return (
    <ol className="wizard-steps" aria-label="Add Host progress">
      {STEPS.map((label, index) => (
        <li
          key={label}
          aria-current={index === step ? "step" : undefined}
          data-completed={index < step}
        >
          {label}
        </li>
      ))}
    </ol>
  );
}

function editorAction(saving: boolean, busy: string | null, step: number, pins: number) {
  if (saving) return busy === "save" ? "Saving…" : "Save Host";
  return step === 1 && pins === 0 ? "Verify Later" : "Next";
}

function OptionalSecret({
  stored,
  ...props
}: Omit<Parameters<typeof SecretField>[0], "stored"> & { stored?: boolean }) {
  return (
    <OptionalField
      label={`Add ${props.label}`}
      active={Boolean(stored) || props.change.action !== "keep"}
    >
      <SecretField {...props} stored={Boolean(stored)} />
    </OptionalField>
  );
}

const OptionalField: FC<PropsWithChildren<{ label: string; active: boolean }>> = ({
  label,
  active,
  children,
}) => {
  const [shown, setShown] = useState(false);
  return active || shown ? (
    children
  ) : (
    <button type="button" className="text-button self-start" onClick={() => setShown(true)}>
      {label}
    </button>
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

/** The security key the server asks for on top of the other credentials. */
const PasskeyField: FC<KeyFieldProps> = ({ keys, value, onChange, onManage }) => (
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
      For a server that also asks for a security key. Add the key under Manage Passkeys first.
    </p>
    <button type="button" className="text-button self-start" onClick={onManage}>
      Manage Passkeys
    </button>
  </>
);

function getHostKeyScope(host: HostView | undefined, pinned: HostKey[], form: HostForm) {
  const keeps =
    host &&
    needsHostKeyConfirmation(host, pinned, form.password, form.totp, form.key, form.securityKey);
  if (!keeps) {
    return null;
  }
  return {
    id: host.id,
    address: form.address,
    port: form.port,
    user: form.user,
    hostKeys: form.hostKeys,
  };
}

const HostKeyConfirmation: FC<{
  scope: HostKeyScope | null;
  hasPassword: boolean;
  password: string;
  onChange: (password: string) => void;
}> = ({ scope, hasPassword, password, onChange }) =>
  scope &&
  hasPassword && (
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
      <p className="hint">Confirm to use the saved sign-in credentials with the new host key.</p>
    </div>
  );

const HostKeySecurityConfirmation: FC<{
  scope: HostKeyScope | null;
  scopeKey: string;
  hasSecurityKey: boolean;
  verified: boolean;
  onConfirmed: () => void;
}> = ({ scope, scopeKey, hasSecurityKey, verified, onConfirmed }) =>
  scope &&
  hasSecurityKey && (
    <div className="panel">
      {verified ? (
        <p role="status">Security key verified. Test or save this host.</p>
      ) : (
        <CredentialConfirmation
          key={scopeKey}
          change={{ trustHostKeys: scope }}
          label="Confirm with Security Key"
          onConfirmed={onConfirmed}
        />
      )}
    </div>
  );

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
      setOffered(found);
      setChosen([]);
    } catch (failure) {
      setError(failureText(failure));
    } finally {
      setScanning(false);
    }
  };

  const alreadyTrusted = new Set(pinned.map((item) => item.key));
  const offeredKeys = new Set(offered?.map((item) => item.key));
  const accepted = offered?.filter((item) => chosen.includes(item.key)) ?? [];
  const added = accepted.filter((item) => !alreadyTrusted.has(item.key));
  const replace = () => {
    onChange(accepted);
    setOffered(null);
  };
  const keepAndAdd = () => {
    onChange([...pinned, ...added]);
    setOffered(null);
  };

  return (
    <div className="panel">
      <h2 className="text-sm font-semibold">Verify Host Keys</h2>
      <Button
        variant="white"
        disabled={busy || scanning || address === "" || port < 1 || port > 65535}
        onClick={scan}
      >
        {scanning ? "Scanning" : "Scan Host Keys"}
      </Button>
      {pinned.length === 0 ? (
        <p className="hint">
          No host key is trusted yet. Scan the host and compare the fingerprints with the server's
          before trusting one.
        </p>
      ) : (
        <ul aria-label="Trusted keys" className="flex flex-col gap-1">
          {pinned.map((item) => (
            <li key={item.key} className="flex items-start gap-2">
              <span className="flex-1 min-w-0">
                <span className="mono break-all">{item.fingerprint}</span>
                {offered && !offeredKeys.has(item.key) && (
                  <span className="hint block">Trusted key absent from this scan</span>
                )}
              </span>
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
          <legend className="hint">Keys offered by this scan</legend>
          <p className="hint">Compare new fingerprints with the server before trusting them.</p>
          {offered.length === 0 && <p className="hint">The host returned no keys.</p>}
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
              <span className="min-w-0">
                <span className="mono break-all">{item.fingerprint}</span>
                <span className="hint block">
                  {alreadyTrusted.has(item.key) ? "Trusted" : "New"}
                </span>
              </span>
            </label>
          ))}
          {offered.length > 0 && (
            <div className="flex flex-wrap gap-2">
              <Button variant="white" disabled={added.length === 0} onClick={keepAndAdd}>
                {pinned.length === 0 ? "Trust Selected" : "Add Selected"}
              </Button>
              {pinned.length > 0 && (
                <Button variant="white" disabled={accepted.length === 0} onClick={replace}>
                  Replace Trusted Keys
                </Button>
              )}
            </div>
          )}
        </fieldset>
      )}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </div>
  );
};

export default HostPage;
