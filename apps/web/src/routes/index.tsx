import "@web/assets/styles/main.css";
import { CreateStore } from "@web/components/Store/CreateStore";
import { HostAsk } from "@web/components/Store/HostAsk";
import { PreviousStore } from "@web/components/Store/PreviousStore";
import { StoreProblem } from "@web/components/Store/StoreProblem";
import { UnlockStore } from "@web/components/Store/UnlockStore";
import { DefaultLoading } from "@web/components/Suspense/DefaultLoading";
import HomePage from "@web/routes/home/page";
import HostPage from "@web/routes/host/page";
import KeysPage from "@web/routes/keys/page";
import NotFoundPage from "@web/routes/not-found/page";
import path from "@web/routes/path";
import SettingsPage from "@web/routes/settings/page";
import { useStatus } from "@web/status/StatusProvider";
import { Navigate, Route, Routes, useMatch } from "react-router-dom";

/** The store comes first: until it is unlocked, every path shows Create Store or Unlock. */
export function AppRouter() {
  const { status, problem, refresh } = useStatus();
  const home = useMatch(path.home);
  const hostRoute = useMatch("/hosts/*");
  if (!status && problem) {
    return <StoreProblem problem={problem} onRetry={refresh} />;
  }
  if (!status) {
    return <DefaultLoading />;
  }
  if (status.startupProblem) {
    return (
      <StoreProblem
        title="SSHable Could Not Start"
        problem={`${status.startupProblem} Restart SSHable after fixing the problem.`}
      />
    );
  }
  const notices = [status.settingsProblem, status.seenWarning, status.recoveredCopyNotice]
    .filter((notice) => Boolean(notice))
    .map((notice) => (
      <p key={notice} role="alert" className="panel text-sm wrap-anywhere">
        {notice}
      </p>
    ));
  if (status.store === "missing") {
    return (
      <>
        {notices}
        {hostRoute && <Navigate to={path.home} replace />}
        {status.previousCopy && <PreviousStore copy={status.previousCopy} />}
        <CreateStore
          problem={status.problem}
          allowCreate={!status.problem && !status.previousCopy}
        />
      </>
    );
  }
  if (status.store === "locked") {
    return (
      <>
        {notices}
        {hostRoute && <Navigate to={path.home} replace />}
        <UnlockStore key={status.usingPreviousCopy ? "previous" : "current"} />
      </>
    );
  }
  return (
    <div className="flex flex-col gap-3">
      {notices}
      {!home && !hostRoute && status.ask && <HostAsk key={status.ask.name} ask={status.ask} />}
      <Routes key={status.path ?? "store"}>
        <Route path={path.home} element={<HomePage />}>
          <Route path={path.newHost} element={<HostPage />} />
          <Route path={path.host} element={<HostPage />} />
        </Route>
        <Route path={path.keys} element={<KeysPage />} />
        <Route path={path.settings} element={<SettingsPage />} />
        <Route path={path.notFound} element={<NotFoundPage />} />
      </Routes>
    </div>
  );
}
