import { HashRouter, Navigate, Route, Routes } from "react-router-dom";
import { ConsolePage } from "./components/console/ConsolePage";
import { DashboardPage } from "./components/dashboard/DashboardPage";
import { LandingPage } from "./components/landing/LandingPage";

export function App() {
  return (
    <HashRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/console" element={<ConsolePage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </HashRouter>
  );
}

export default App;
