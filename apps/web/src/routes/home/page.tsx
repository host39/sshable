import { api, failureText, type Row } from "@web/api";
import Button from "@web/components/Button/Button";
import { HostDetails } from "@web/components/Hosts/HostDetails";
import { HostRow } from "@web/components/Hosts/HostRow";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { WorkspaceDialog } from "@web/components/Layout/WorkspaceDialog";
import { HostAsk } from "@web/components/Store/HostAsk";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { useEffect, useState } from "react";
import { Link, Outlet, useMatch, useNavigate } from "react-router-dom";

const FILTERS = [
  ["all", "All"],
  ["connected", "Connected"],
  ["attention", "Needs attention"],
] as const;
type Filter = (typeof FILTERS)[number][0];

function needsAttention(row: Row) {
  return (
    ["failed", "reconnecting", "touch", "pin", "locked"].includes(row.status) ||
    (row.status === "off" && Boolean(row.failure))
  );
}

function useWideWorkspace() {
  const [wide, setWide] = useState(() => matchMedia("(min-width: 720px)").matches);
  useEffect(() => {
    const media = matchMedia("(min-width: 720px)");
    const update = () => setWide(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return wide;
}

export default function HomePage() {
  const { status, refresh } = useStatus();
  const navigate = useNavigate();
  const editing = Boolean(useMatch("/hosts/*"));
  const wide = useWideWorkspace();
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [selection, select] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState(() =>
    Boolean(sessionStorage.getItem("sshable.lock-notice"))
  );
  const hosts = status?.hosts ?? [];
  const selected = hosts.find((host) => host.id === selection);
  const triggers = status?.lockTriggers;
  const showLockNotice =
    triggers && !dismissed && Object.values(triggers).every((value) => value === "unavailable");
  const ask = status?.ask;
  const detailDialog = Boolean(selected && !wide && !editing);
  const matches = (name: string, address: string, user: string) =>
    [name, address, user, `${user}@${address}`].some((value) =>
      value.toLowerCase().includes(query.trim().toLowerCase())
    );
  const visible = hosts.filter((host) => {
    if (!matches(host.name, host.address, host.user)) return false;
    if (filter === "connected") return host.row.status === "connected";
    if (filter === "attention") return needsAttention(host.row);
    return true;
  });

  async function lock() {
    try {
      await api.lock();
      await refresh();
    } catch (failure) {
      setError(failureText(failure));
    }
  }

  return (
    <section className="workspace" aria-labelledby="hosts-heading">
      {!editing && <PageTitle />}
      <header className="workspace-header">
        <h1 id="hosts-heading" className="page-heading">
          Hosts
        </h1>
        <Button data-workspace-focus onClick={() => navigate(path.newHost)}>
          Add Host
        </Button>
      </header>
      <nav className="workspace-tools" aria-label="Workspace">
        <Link to={path.keys} className="text-button">
          Keys
        </Link>
        <Link to={path.settings} className="text-button">
          Settings
        </Link>
        <button type="button" className="text-button" onClick={lock}>
          Lock
        </button>
      </nav>
      {error && (
        <p className="error-text" role="alert">
          {error}
        </p>
      )}
      {showLockNotice && (
        <aside className="panel" aria-label="Automatic locking">
          <p>Automatic locking is unavailable. Use Lock before leaving this computer.</p>
          <div className="flex items-center gap-2">
            <Link to={path.settings} className="text-button">
              Lock settings
            </Link>
            <button
              type="button"
              className="text-button"
              onClick={() => {
                sessionStorage.setItem("sshable.lock-notice", "dismissed");
                setDismissed(true);
              }}
            >
              Dismiss
            </button>
          </div>
        </aside>
      )}
      {ask && !editing && !detailDialog && <HostAsk key={ask.name} ask={ask} />}
      <div className="workspace-split">
        <div className="min-w-0">
          <div className="workspace-filters">
            <input
              className="field"
              type="search"
              aria-label="Search hosts"
              placeholder="Search hosts"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
            <label className="sr-only" htmlFor="host-filter">
              Filter hosts
            </label>
            <select
              id="host-filter"
              className="field"
              value={filter}
              onChange={(event) => setFilter(event.target.value as Filter)}
            >
              {FILTERS.map(([value, name]) => (
                <option key={value} value={value}>
                  {name}
                </option>
              ))}
            </select>
          </div>
          <ul className="host-list" aria-label="Hosts">
            {visible.map((host) => (
              <HostRow
                key={host.id}
                host={host}
                selected={selected?.id === host.id}
                onSelect={() => select(host.id)}
              />
            ))}
            {visible.length === 0 && (
              <li className="workspace-empty">
                {hosts.length ? "No hosts match." : "No hosts yet. Add a host to start connecting."}
                {hosts.length > 0 && (
                  <button
                    className="text-button"
                    type="button"
                    onClick={() => {
                      setQuery("");
                      setFilter("all");
                    }}
                  >
                    Clear filters
                  </button>
                )}
              </li>
            )}
          </ul>
        </div>
        {wide && selected && (
          <HostDetails key={selected.id} host={selected} onClose={() => select(null)} />
        )}
      </div>
      {detailDialog && selected && (
        <WorkspaceDialog title={selected.name} onDismiss={() => select(null)}>
          {ask && <HostAsk key={ask.name} ask={ask} />}
          <HostDetails key={selected.id} host={selected} onClose={() => select(null)} />
        </WorkspaceDialog>
      )}
      <Outlet />
    </section>
  );
}
