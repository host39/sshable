import genericErrorIllustration from "@web/assets/images/generic-error.svg";
import Button from "@web/components/Button/Button";
import { CenteredPage } from "@web/components/Layout/CenteredPage";
import type { FC } from "react";

type StoreProblemProps = {
  problem: string;
  onRetry: () => void;
};

/** Shown when the state of the store cannot be read at all, so neither Create nor Unlock fits. */
export const StoreProblem: FC<StoreProblemProps> = ({ problem, onRetry }) => (
  <CenteredPage>
    <img src={genericErrorIllustration} alt="" className="mx-auto mb-6 h-40 w-auto" />
    <h1 className="text-2xl font-semibold tracking-tight">Your Hosts Could Not Be Read</h1>
    <p role="alert" className="mt-3 text-sm wrap-anywhere text-slate-600 dark:text-slate-400">
      {problem}
    </p>
    <Button className="mt-6" onClick={onRetry} variant="blue">
      Try Again
    </Button>
  </CenteredPage>
);
