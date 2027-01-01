import { api, failureText, type HostView, keepForm } from "@web/api";
import Button from "@web/components/Button/Button";
import { rowReason, StatusBadge } from "@web/components/Hosts/StatusBadge";
import { Toggle } from "@web/components/Hosts/Toggle";
import { hostPath } from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { type FC, type KeyboardEvent, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

type Note = { text: string; error: boolean };

/** One host: name, address, status and its switch, with a menu for Edit, Test and Remove. */
export const HostRow: FC<{ host: HostView }> = ({ host }) => {
  const { refresh } = useStatus();
  const navigate = useNavigate();
  const [menu, setMenu] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const items = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (menu) {
      items.current?.querySelector("button")?.focus();
    }
  }, [menu]);

  const act = async (action: () => Promise<void>, done?: string) => {
    setBusy(true);
    setNote(null);
    if (menu) {
      trigger.current?.focus();
      setMenu(false);
    }
    try {
      await action();
      if (done) {
        setNote({ text: done, error: false });
      }
    } catch (failure) {
      setNote({ text: failureText(failure), error: true });
    } finally {
      setBusy(false);
      await refresh();
    }
  };

  const toggle = (on: boolean) => {
    const action = on ? api.enableHost(host.id) : api.disableHost(host.id);
    // The row shows the failure; the note would repeat it.
    act(() => action.catch(() => undefined));
  };

  const menuKeys = (event: KeyboardEvent) => {
    if (!menu) {
      return;
    }
    if (event.key === "Escape") {
      trigger.current?.focus();
      setMenu(false);
      setConfirming(false);
      return;
    }
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step) {
      event.preventDefault();
      const buttons: (HTMLElement | null)[] = Array.from(
        items.current?.querySelectorAll("button") ?? []
      );
      const current = buttons.indexOf(document.activeElement as HTMLElement | null);
      buttons.at((current + step) % buttons.length)?.focus();
    }
  };

  const reason = rowReason(host.row);
  const failed = host.row.status === "failed";

  return (
    <li className="flex flex-col gap-1 px-3 py-2">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate font-medium">{host.name}</span>
            <StatusBadge row={host.row} />
          </div>
          <div className="truncate text-xs text-slate-500 dark:text-slate-400">
            {host.user}@{host.address}
            {host.port === 22 ? "" : `:${host.port}`}
          </div>
        </div>
        {/* biome-ignore lint/a11y/noStaticElementInteractions: arrows move in the menu, Escape and leaving close it */}
        <div
          className="relative"
          onKeyDown={menuKeys}
          onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget)) {
              setMenu(false);
              setConfirming(false);
            }
          }}
        >
          <button
            ref={trigger}
            type="button"
            className="text-button px-3 text-lg leading-none"
            aria-label={`Actions for ${host.name}`}
            aria-haspopup="menu"
            aria-expanded={menu}
            onClick={() => {
              setMenu(!menu);
              setConfirming(false);
            }}
          >
            ⋯
          </button>
          {menu && (
            <div
              ref={items}
              role="menu"
              className="absolute right-0 z-10 mt-1 flex w-44 flex-col rounded-md border border-gray-200 bg-white py-1 shadow-lg dark:border-gray-700 dark:bg-gray-800"
            >
              <MenuItem label="Edit" onClick={() => navigate(hostPath(host.id))} />
              <MenuItem
                label="Test Connection"
                onClick={() =>
                  act(() => api.testHost(host.id, keepForm(host)), "The connection works.")
                }
              />
              {confirming ? (
                <MenuItem
                  label="Remove for Good"
                  danger
                  onClick={() => act(() => api.removeHost(host.id))}
                />
              ) : (
                <MenuItem label="Remove" danger onClick={() => setConfirming(true)} />
              )}
            </div>
          )}
        </div>
        <Toggle
          checked={host.enabled}
          label={`Connect ${host.name}`}
          disabled={busy}
          onChange={toggle}
        />
      </div>
      {reason && <p className="hint">{reason}</p>}
      {note && (
        <p role={note.error ? "alert" : "status"} className={note.error ? "error-text" : "hint"}>
          {note.text}
        </p>
      )}
      {failed && (
        <div>
          <Button variant="white" onClick={() => act(() => api.retry(host.id))}>
            Retry
          </Button>
        </div>
      )}
    </li>
  );
};

const MenuItem: FC<{ label: string; danger?: boolean; onClick: () => void }> = ({
  label,
  danger,
  onClick,
}) => (
  <button
    type="button"
    role="menuitem"
    onClick={onClick}
    className={`px-3 py-1.5 text-left text-sm hover:bg-gray-100 focus-visible:bg-gray-100 focus-visible:outline-none dark:hover:bg-gray-700 dark:focus-visible:bg-gray-700 ${
      danger ? "text-red-600 dark:text-red-400" : ""
    }`}
  >
    {label}
  </button>
);
