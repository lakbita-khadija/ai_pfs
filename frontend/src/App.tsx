import { Navigate, Route, Routes } from "react-router-dom";
import LiveSecurityMonitor from "./pages/LiveSecurityMonitor";
import ThreatMonitoring from "./pages/ThreatMonitoring";
import ApprovalCenter from "./pages/ApprovalCenter";
import { ProtectedRoute } from "./auth/ProtectedRoute";
import { MainLayout } from "./components/layout/MainLayout";
import LiveWorkspace from "./pages/LiveWorkspace";
import AttackSimulation from "./pages/AttackSimulation";
import AuditTrail from "./pages/AuditTrail";
import DetectionAnalytics from "./pages/DetectionAnalytics";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Settings from "./pages/Settings";


export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<MainLayout />}>
          <Route index element={<Overview />} />
          <Route path="lab" element={<AttackSimulation />} />
          <Route path="monitor" element={<LiveSecurityMonitor />} />
          <Route path="threats" element={<ThreatMonitoring />} />
          <Route path="approvals" element={<ApprovalCenter />} />
          <Route path="audit" element={<AuditTrail />} />
          <Route path="analytics" element={<DetectionAnalytics />} />
          <Route path="settings" element={<Settings />} />
          <Route path="workspace" element={<LiveWorkspace />} />
          {/* L'ancienne page d'aperçu « Security Inspector » (données factices) est retirée : le vrai Security Inspector est dans le Workspace. */}
          <Route path="inspector" element={<Navigate to="/workspace" replace />} />
          <Route path="incidents" element={<Navigate to="/threats" replace />} />
          <Route path="*" element={<p>Page introuvable.</p>} />
        </Route>
      </Route>
    </Routes>
  );
}
