import type { Row } from "@web/api";
import type { FC } from "react";

const LABELS: Record<Row["status"], string> = {
  off: "Off",
  connecting: "Connecting",
  touch: "Touch Your Key",
  pin: "Enter PIN",
  connected: "Connected",
  reconnecting: "Reconnecting",
  locked: "Locked",
  failed: "Failed",
};

const COLORS: Record<Row["status"], string> = {
  off: "bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200",
  connecting: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-100",
  touch: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-100",
  pin: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-100",
  connected: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-100",
  reconnecting: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-100",
  locked: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-100",
  failed: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-100",
};

export const StatusBadge: FC<{ row: Row }> = ({ row }) => {
  const label = row.status === "failed" && row.retrying ? "Failed, Retrying" : LABELS[row.status];
  return (
    <span
      className={`shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${COLORS[row.status]}`}
    >
      {label}
    </span>
  );
};

/** The reason under a row, when there is one. */
export function rowReason(row: Row): string | null {
  switch (row.status) {
    case "off":
      return row.failure;
    case "reconnecting":
      return row.reason;
    case "failed":
      return row.reason;
    case "locked":
      return "The connection dropped while the store was locked. It reconnects after the unlock.";
    default:
      return null;
  }
}
