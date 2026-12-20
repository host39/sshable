import { listen } from "@tauri-apps/api/event";
import { api, failureText, type PickerView } from "@web/api";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { log } from "@web/logging";
import { type FC, type KeyboardEvent, useCallback, useEffect, useRef, useState } from "react";

/** Sent by the app each time the pick shortcut shows the picker. */
const OPENED = "picker-opened";

type Choice = { hostId: string; hostName: string; secretId: string; name: string };

/**
 * The quick secret picker (#26): its own small window, opened by the pick shortcut. It lists the
 * names of the connected hosts' quick secrets; Enter or a click copies one and closes it. Values
 * never reach this window: the app copies them itself.
 */
const PickerPage: FC = () => {
  const [view, setView] = useState<PickerView | null>(null);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    setFilter("");
    setSelected(0);
    setError(null);
    api.picker().then(setView, (failure) => setError(failureText(failure)));
    input.current?.focus();
  }, []);

  useEffect(() => {
    load();
    const stop = listen(OPENED, load);
    return () => {
      stop.then((unlisten) => unlisten());
    };
  }, [load]);

  const words = filter.trim().toLowerCase();
  const choices: Choice[] = (view?.hosts ?? []).flatMap((host) =>
    host.secrets
      .filter(
        (secret) =>
          words === "" ||
          secret.name.toLowerCase().includes(words) ||
          host.name.toLowerCase().includes(words)
      )
      .map((secret) => ({
        hostId: host.id,
        hostName: host.name,
        secretId: secret.id,
        name: secret.name,
      }))
  );
  const current = Math.min(selected, Math.max(choices.length - 1, 0));

  const copy = async (choice: Choice) => {
    setError(null);
    try {
      await api.copySecret(choice.hostId, choice.secretId);
    } catch (failure) {
      setError(failureText(failure));
    }
  };

  const hide = () =>
    api
      .hidePicker()
      .catch((failure) => log("warn", "web.picker.hide.failed", { error: String(failure) }));

  const keys = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      event.preventDefault();
      hide();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      setSelected(Math.min(current + 1, choices.length - 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setSelected(Math.max(current - 1, 0));
    } else if (event.key === "Enter" && choices[current]) {
      event.preventDefault();
      copy(choices[current]);
    }
  };

  const connected = (view?.hosts.length ?? 0) > 0;
  const empty = !connected
    ? "No host is connected. Turn a host on to use its quick secrets."
    : choices.length === 0 && words === ""
      ? "The connected hosts have no quick secrets. Add them in a host's form."
      : choices.length === 0
        ? "No quick secret matches."
        : null;

  return (
    <section
      aria-label="Quick Secrets"
      className="flex h-screen flex-col gap-2 border border-gray-300 bg-white p-3 dark:border-gray-600 dark:bg-gray-800"
    >
      <PageTitle page="Quick Secrets" />
      <input
        ref={input}
        className="field"
        aria-label="Filter quick secrets"
        aria-controls="quick-secrets"
        placeholder="Type to filter"
        spellCheck={false}
        autoComplete="off"
        value={filter}
        onChange={(event) => {
          setFilter(event.target.value);
          setSelected(0);
        }}
        onKeyDown={keys}
      />
      {empty && <p className="hint">{empty}</p>}
      <ul id="quick-secrets" className="flex flex-1 flex-col overflow-y-auto">
        {choices.map((choice, index) => (
          <li key={`${choice.hostId}/${choice.secretId}`}>
            {(index === 0 || choices[index - 1].hostId !== choice.hostId) && (
              <p className="hint px-2 pt-2 font-semibold">{choice.hostName}</p>
            )}
            <button
              type="button"
              aria-current={index === current}
              className={`w-full rounded-md px-2 py-1.5 text-left text-sm ${
                index === current
                  ? "bg-blue-600 text-white"
                  : "hover:bg-gray-100 dark:hover:bg-gray-700"
              }`}
              onMouseEnter={() => setSelected(index)}
              onClick={() => copy(choice)}
            >
              {choice.name}
            </button>
          </li>
        ))}
      </ul>
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
      <p className="hint">Enter copies, Esc closes. The clipboard clears itself.</p>
    </section>
  );
};

export default PickerPage;
