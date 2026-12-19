import { api } from "@web/api";
import Button from "@web/components/Button/Button";
import { HostRow } from "@web/components/Hosts/HostRow";
import { PageTitle } from "@web/components/Layout/PageTitle";
import path from "@web/routes/path";
import { useStatus } from "@web/status/StatusProvider";
import { useNavigate } from "react-router-dom";

const HomePage = () => {
  const { status, refresh } = useStatus();
  const navigate = useNavigate();
  const hosts = status?.hosts ?? [];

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
