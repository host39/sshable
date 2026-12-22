import { api, failureText, type Status } from "@web/api";
import { log } from "@web/logging";
import {
  createContext,
  type FC,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";

/** How often the window reads the hosts' states while it is open. */
const POLL_MS = 1000;

type StatusContextValue = {
  /** `null` until the first answer. */
  status: Status | null;
  /** Why the last reading failed. */
  problem: string | null;
  refresh: () => Promise<void>;
};

const StatusContext = createContext<StatusContextValue | null>(null);

/** Reads the store and host states once a second, and at once after every action. */
export const StatusProvider: FC<{ children: ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<Status | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.status());
      setProblem(null);
    } catch (error) {
      setProblem(failureText(error));
      log("warn", "web.status.load.failed", { error: String(error) });
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, POLL_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return (
    <StatusContext.Provider value={{ status, problem, refresh }}>{children}</StatusContext.Provider>
  );
};

export function useStatus(): StatusContextValue {
  const value = useContext(StatusContext);
  if (!value) {
    throw new Error("useStatus needs a StatusProvider");
  }
  return value;
}
