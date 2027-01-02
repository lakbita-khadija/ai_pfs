import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./auth/ProtectedRoute";
import { NotFound, RequirePermission } from "./auth/RequirePermission";
import { MainLayout } from "./components/layout/MainLayout";
import ApprovalCenter from "./pages/ApprovalCenter";
import AuditTrail from "./pages/AuditTrail";
import DetectionAnalytics from "./pages/DetectionAnalytics";
import GoogleCallback from "./pages/GoogleCallback";
import LiveSecurityMonitor from "./pages/LiveSecurityMonitor";
import LiveWorkspace from "./pages/LiveWorkspace";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Settings from "./pages/Settings";
import ThreatMonitoring from "./pages/ThreatMonitoring";

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<MainLayout />}>
          <Route index element={<RequirePermission permission="overview:view"><Overview /></RequirePermission>} />
          <Route path="overview" element={<Navigate to="/" replace />} />
          <Route path="workspace" element={<RequirePermission permission="workspace:use"><LiveWorkspace /></RequirePermission>} />
          <Route path="monitor" element={<RequirePermission permission="events:view"><LiveSecurityMonitor /></RequirePermission>} />
          <Route path="threats" element={<RequirePermission permission="incidents:view"><ThreatMonitoring /></RequirePermission>} />
          <Route path="approvals" element={<RequirePermission permission={["approvals:own", "approvals:view"]}><ApprovalCenter /></RequirePermission>} />
          <Route path="audit" element={<RequirePermission permission="audit:view"><AuditTrail /></RequirePermission>} />
          <Route path="analytics" element={<RequirePermission permission="analytics:view"><DetectionAnalytics /></RequirePermission>} />
          <Route path="settings" element={<RequirePermission permission="settings:view"><Settings /></RequirePermission>} />
          {/* Retour du consentement Google (OAuth). Le backend n'accepte la fin de connexion que d'un ADMIN. */}
          <Route path="integrations/google/callback" element={<RequirePermission permission="integrations:manage"><GoogleCallback /></RequirePermission>} />
          {/* Redirections d'anciennes adresses. Le laboratoire de simulation est retiré : /lab affiche « Page introuvable ». */}
          <Route path="inspector" element={<Navigate to="/workspace" replace />} />
          <Route path="incidents" element={<Navigate to="/threats?tab=incidents" replace />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Route>
    </Routes>
  );
}
