import "@web/assets/styles/main.css";
import HomePage from "@web/routes/home/page";
import NotFoundPage from "@web/routes/not-found/page";
import path from "@web/routes/path";
import { Route, Routes } from "react-router-dom";

export function AppRouter() {
  return (
    <Routes>
      <Route path={path.home} element={<HomePage />} />
      <Route path={path.notFound} element={<NotFoundPage />} />
    </Routes>
  );
}
