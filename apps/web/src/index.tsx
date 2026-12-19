import { ErrorBoundary } from "@web/components/Error/ErrorBoundary";
import { Layout } from "@web/components/Layout/Base";
import { DefaultLoading } from "@web/components/Suspense/DefaultLoading";
import { AppRouter } from "@web/routes";
import { StatusProvider } from "@web/status/StatusProvider";
import React, { Suspense } from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

const container = document.getElementById("root");
if (container) {
  ReactDOM.createRoot(container).render(
    <React.StrictMode>
      <BrowserRouter>
        <ErrorBoundary>
          <StatusProvider>
            <Layout>
              <Suspense fallback={<DefaultLoading />}>
                <AppRouter />
              </Suspense>
            </Layout>
          </StatusProvider>
        </ErrorBoundary>
      </BrowserRouter>
    </React.StrictMode>
  );
}
