// The app's commands (`packages/native/src/app/commands.rs`). Views carry no secret; secrets only
// go out, inside forms.
import { invoke } from "@tauri-apps/api/core";

export type StoreState = "missing" | "locked" | "unlocked";

export type Row =
  | { status: "off"; failure: string | null }
  | { status: "connecting" }
  | { status: "touch" }
  | { status: "pin" }
  | { status: "connected" }
  | { status: "reconnecting"; reason: string | null }
  | { status: "locked" }
  | { status: "failed"; reason: string; retrying: boolean };

export type HostKey = { key: string; fingerprint: string };

export type HostView = {
  id: string;
  name: string;
  address: string;
  port: number;
  user: string;
  password: boolean;
  totp: boolean;
  key: string | null;
  securityKey: string | null;
  secrets: { id: string; name: string }[];
  hostKeys: HostKey[];
  enabled: boolean;
  row: Row;
};

export type KeyView = {
  id: string;
  name: string;
  kind: "file" | "securityKey" | "pkcs11";
  public: string;
  fingerprint: string;
};

/** A host whose sign-in waits for its security key: for a touch, or for the PIN `pin` explains. */
export type KeyChoice = { id: string; label: string };

export type Ask = { name: string; pin: string | null; choices: KeyChoice[] };

/** An SSH key on a connected security key. */
export type FoundKey = { application: string; user: string; fingerprint: string };

export type TriggerAvailability = "checking" | "unavailable" | "desktopDependent" | "available";

export type Status = {
  store: StoreState;
  path: string | null;
  problem: string | null;
  lockTriggers: {
    sleep: TriggerAvailability;
    screenLock: TriggerAvailability;
    idle: TriggerAvailability;
  } | null;
  settingsProblem: string | null;
  seenWarning: string | null;
  startupProblem: string | null;
  previousCopy: PreviousCopy | null;
  usingPreviousCopy: boolean;
  recoveredCopyNotice: string | null;
  hosts: HostView[];
  keys: KeyView[];
  /** Whether the store opens with a password. */
  password: boolean;
  recoveryKey: boolean;
  /** The security keys that open the store; their names are missing while it is locked. */
  securityKeys: { id: string; name: string | null }[];
  ask: Ask | null;
};

export type SecretChange =
  { action: "keep" } | { action: "clear" } | { action: "set"; value: string };

export type HostForm = {
  name: string;
  address: string;
  port: number;
  user: string;
  password: SecretChange;
  totp: SecretChange;
  key: string | null;
  securityKey: string | null;
  secrets: { id: string | null; name: string; value: string | null }[];
  hostKeys: string[];
};

export type KeyForm =
  | { type: "generate"; name: string }
  | { type: "pkcs11"; name: string; provider: string; public: string; pin: string | null };

export type WhileLocked = "keepOpen" | "closeAll";

export type Shortcuts = { pick: string; repeat: string };

export type SettingsForm = {
  controlPath: string;
  whileLocked: WhileLocked;
  idleLockMinutes: number;
  shortcuts: Shortcuts;
  clipboardSeconds: number;
};

/** The settings as read: also why the shortcuts are not set up, or what to do instead. */
export type SettingsView = SettingsForm & { shortcutNote: string | null };

/** The quick secret picker: names of the connected hosts' secrets, never a value. */
export type PickerView = {
  locked: boolean;
  hosts: { id: string; name: string; secrets: { id: string; name: string }[] }[];
};

/** A failed command: `rollback` when Open Anyway may help, `pin` when a security key wants its PIN. */
export type Failure = {
  kind: "rollback" | "pin" | "error" | "choose-key";
  message: string;
  device?: string;
};

/** The person-facing text of a failed command. */
export function failureText(error: unknown): string {
  if (typeof error === "object" && error !== null && "message" in error) {
    return String((error as Failure).message);
  }
  return String(error);
}

export type PreviousCopy = { epoch: number; modified: number | null };

export function isDamaged(error: unknown): boolean {
  return typeof error === "object" && error !== null && "kind" in error && error.kind === "damaged";
}

export function isRollback(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as Failure).kind === "rollback";
}

export function wantsPin(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as Failure).kind === "pin";
}

export function wantsKeyChoice(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as Failure).kind === "choose-key";
}

/** The form of a saved host with every secret kept, for Test Connection and toggles of fields. */
export function keepForm(host: HostView): HostForm {
  return {
    name: host.name,
    address: host.address,
    port: host.port,
    user: host.user,
    password: { action: "keep" },
    totp: { action: "keep" },
    key: host.key,
    securityKey: host.securityKey,
    secrets: host.secrets.map((secret) => ({ id: secret.id, name: secret.name, value: null })),
    hostKeys: host.hostKeys.map((hostKey) => hostKey.key),
  };
}

/** How far Rotate Store Key is: done once `left`, the security keys to touch, is empty. */
export type RotationView = {
  left: string[];
  /** The new recovery key in place of the old one, to show once. */
  recoveryKey: string | null;
};

export type HostKeyScope = Pick<HostForm, "address" | "port" | "user" | "hostKeys"> & {
  id: string;
};

export type CredentialChange =
  | "addPassword"
  | "enrollKey"
  | "makeRecoveryKey"
  | "registerProvider"
  | { trustHostKeys: HostKeyScope };

export const api = {
  status: () => invoke<Status>("status"),
  createStore: (password: string) => invoke<void>("create_store", { password }),
  unlock: (password: string, anyway = false) => invoke<void>("unlock", { password, anyway }),
  unlockWithKey: (pin: string | null, anyway = false, device: string | null = null) =>
    invoke<void>("unlock_with_key", { pin, anyway, device }),
  authorizeStoreChange: (change: CredentialChange, pin: string | null, device: string | null) =>
    invoke<void>("authorize_store_change", { change, pin, device }),
  addSecurityKey: (
    name: string,
    password: string | null,
    pin: string | null,
    device: string | null
  ) => invoke<void>("add_security_key", { name, password, pin, device }),
  removeSecurityKey: (id: string) => invoke<void>("remove_security_key", { id }),
  cancelRequest: () => invoke<void>("cancel_request"),
  rotateStoreKey: (password: string | null) =>
    invoke<RotationView>("rotate_store_key", { password }),
  rotateSecurityKey: (pin: string | null, device: string | null) =>
    invoke<RotationView>("rotate_security_key", { pin, device }),
  newRecoveryKey: (password: string | null) => invoke<string>("new_recovery_key", { password }),
  removeRecoveryKey: () => invoke<void>("remove_recovery_key"),
  recover: (key: string, next: string, anyway: boolean) =>
    invoke<void>("recover", { key, new: next, anyway }),
  answerAsk: (pin: string) => invoke<void>("answer_ask", { pin }),
  chooseSignInKey: (id: string) => invoke<void>("choose_sign_in_key", { id }),
  refuseAsk: () => invoke<void>("refuse_ask"),
  securityKeyChoices: () => invoke<KeyChoice[]>("security_key_choices"),
  findKeys: (pin: string | null, device: string | null) =>
    invoke<FoundKey[]>("find_keys", { pin, device }),
  addFoundKey: (name: string, fingerprint: string) =>
    invoke<KeyView>("add_found_key", { name, fingerprint }),
  lock: () => invoke<void>("lock"),
  openStore: () => invoke<boolean>("open_store"),
  openPreviousStore: () => invoke<void>("open_previous_store"),
  exportStore: () => invoke<boolean>("export_store"),
  changePassword: (current: string, next: string) =>
    invoke<void>("change_password", { current, new: next }),
  removePassword: (current: string) => invoke<void>("remove_password", { current }),
  setPassword: (next: string) => invoke<void>("set_password", { new: next }),
  addHost: (form: HostForm) => invoke<string>("add_host", { form }),
  editHost: (id: string, form: HostForm, storePassword: string | null = null) =>
    invoke<void>("edit_host", { id, form, storePassword }),
  removeHost: (id: string) => invoke<void>("remove_host", { id }),
  enableHost: (id: string) => invoke<void>("enable_host", { id }),
  disableHost: (id: string) => invoke<void>("disable_host", { id }),
  retry: (id: string) => invoke<void>("retry", { id }),
  testHost: (id: string | null, form: HostForm, storePassword: string | null = null) =>
    invoke<void>("test_host", { id, form, storePassword }),
  scanHost: (address: string, port: number) => invoke<HostKey[]>("scan_host", { address, port }),
  addKey: (form: KeyForm, storePassword: string | null = null) =>
    invoke<KeyView>("add_key", { form, storePassword }),
  importKey: (name: string, passphrase: string | null) =>
    invoke<KeyView | null>("import_key", { name, passphrase }),
  removeKey: (id: string) => invoke<void>("remove_key", { id }),
  settings: () => invoke<SettingsView>("settings"),
  saveSettings: (form: SettingsForm) => invoke<void>("save_settings", { form }),
  picker: () => invoke<PickerView>("picker"),
  copySecret: (hostId: string, secretId: string) =>
    invoke<void>("copy_secret", { hostId, secretId }),
  hidePicker: () => invoke<void>("hide_picker"),
};
