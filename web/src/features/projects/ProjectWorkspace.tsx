import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, useParams } from "react-router-dom";
import { projectPath, projectWritable, useResource, type ServerConfig } from "../../lib/api";
import type { Detail } from "../../lib/types";
import { shouldPollProject } from "../../domain/logic";
import { QueryState } from "../../shared/components";
import { ApprovalPrompt } from "../../approvals/Approvals";

const Investigation = lazy(() => import("../../investigation/Investigation"));

export default function ProjectWorkspace() {
  const { id = "", view = "" } = useParams();
  const [hitlOpen, setHitlOpen] = useState(false);
  useEffect(() => {
    setHitlOpen(false);
  }, [id]);
  const config = useResource<ServerConfig>("/config", false);
  const query = useResource<Detail>(projectPath(id),
    (data) => shouldPollProject(data?.project.status));
  const data = query.data;
  if (!data) return <QueryState loading={query.isPending} error={query.error}
    retry={() => void query.refetch()} />;
  const p = data.project;
  const allowed = view === "investigation" || view === "report"
    || (view === "approvals" && (p.capabilities.includes("approvals") || p.capabilities.includes("operator_questions") || p.project_type === "dast"))
    || (["assets", "topology"].includes(view) && p.capabilities.includes("asset_inventory"))
    || (view === "coverage" && p.capabilities.includes("asset_intel"))
    || (view === "findings" && p.capabilities.includes("findings"));
  if (!allowed) return <Navigate to={`/projects/${id}/investigation`} replace />;
  return <div className="project-shell">
    {p.capabilities.includes("approvals") && <ApprovalPrompt key={id} id={id}
      active={projectWritable(p, config.data) && p.status === "active"}
      enabled={view !== "approvals" && !hitlOpen} />}
    <Suspense fallback={<QueryState loading />}><Investigation key={id} data={data} onHitlOpenChange={setHitlOpen} /></Suspense>
  </div>;
}
