import genericErrorIllustration from "@web/assets/images/generic-error.svg";
import Button from "@web/components/Button/Button";
import { CenteredPage } from "@web/components/Layout/CenteredPage";
import path from "@web/routes/path";
import type { FC } from "react";

type ErrorViewProps = {
  onRetry: () => void;
};

export const ErrorView: FC<ErrorViewProps> = ({ onRetry }) => {
  return (
    <CenteredPage>
      <img src={genericErrorIllustration} alt="" className="mx-auto mb-6 h-40 w-auto" />
      <h1 className="mt-2 text-2xl font-semibold tracking-tight">Something Went Wrong</h1>
      <p className="mt-3 text-sm text-slate-600 dark:text-slate-400 sm:text-base">
        An unexpected error stopped this page.
      </p>

      <div className="mt-6 flex flex-col gap-3 sm:flex-row sm:justify-center">
        <Button onClick={onRetry} variant="blue">
          Try Again
        </Button>
        {/* A full load: moving to another page alone would keep this view open. */}
        <Button onClick={() => window.location.assign(path.home)} variant="white">
          Back to Hosts
        </Button>
      </div>
    </CenteredPage>
  );
};
