import { Navigate, Route, Routes } from "react-router-dom";

import AuditHistoryPage from "./pages/AuditHistoryPage";
import AuditInputPage from "./pages/AuditInputPage";
import AuditResultPage from "./pages/AuditResultPage";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<AuditInputPage />} />
      <Route path="/audit/:id" element={<AuditResultPage />} />
      <Route path="/history" element={<AuditHistoryPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
