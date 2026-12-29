import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { QueryState } from "./shared/components";
import WorkspaceShell from "./shared/WorkspaceShell";
import LoginBrowserPrompt from "./credentials/LoginBrowserPrompt";
import Home from "./features/projects/Home";
import ProjectWorkspace from "./features/projects/ProjectWorkspace";

const ModelSettings = lazy(() => import("./models/ModelSettings"));
const LoginTakeoverPage = lazy(() => import("./credentials/LoginTakeoverPage"));

export default function App() {
  return (
    <>
      <Routes>
        <Route
          path="/login-browser/:sessionId"
          element={
            <Suspense fallback={<QueryState loading />}>
              <LoginTakeoverPage />
            </Suspense>
          }
        />
        <Route element={<WorkspaceShell />}>
          <Route path="/" element={<Home />} />
          <Route path="/settings/models" element={<ModelSettings />} />
        </Route>
        <Route path="/projects/:id/:view?" element={<ProjectWorkspace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      <LoginBrowserPrompt />
    </>
  );
}
