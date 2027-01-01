import { api } from "@web/api";
import Button from "@web/components/Button/Button";
import { HostRow } from "@web/components/Hosts/HostRow";
import { PageTitle } from "@web/components/Layout/PageTitle";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

const HomePage = () => {
  const { status, refresh } = useStatus();
  const navigate = useNavigate();
  const hosts = status?.hosts ?? [];
  const triggers = status?.lockTriggers;
  const noAutomaticLock =
    triggers && Object.values(triggers).every((value) => value === "unavailable");
  const [dismissed, setDismissed] = useState(false);
  useEffect(() => {
    if (noAutomaticLock && sessionStorage.getItem("sshable.lock-notice")) {
      setDismissed(true);
    }
  }, [noAutomaticLock]);

  const lock = async () => {
    await api.lock();
    await refresh();
  };

  return (
    <section aria-labelledby="hosts-heading" className="flex flex-col gap-3">
      <PageTitle />
      <header className="page-header">
        <h1 id="hosts-heading" className="page-heading">
          Hosts
        </h1>
        <nav className="flex items-center gap-1" aria-label="Store">
          <button type="button" className="text-button" onClick={lock}>
            Lock
          </button>
          <button type="button" className="text-button" onClick={() => navigate(path.settings)}>
            Settings
          </button>
          <Button onClick={() => navigate(path.newHost)}>Add</Button>
        </nav>
      </header>
      {noAutomaticLock && !dismissed && (
        <aside className="panel text-sm" aria-label="Automatic locking">
          <p>Automatic locking is unavailable. Use Lock before leaving this computer.</p>
          <div className="flex items-center gap-3">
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
      <ul aria-label="Hosts" className="host-list">
        {hosts.length === 0 ? (
          <li className="px-4 py-8 text-center text-sm text-gray-500">No Hosts Yet</li>
        ) : (
          hosts.map((host) => <HostRow key={host.id} host={host} />)
        )}
      </ul>
    </section>
  );
};

export default HomePage;
