import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { useAuth } from './contexts/AuthContext';
import Navbar from './components/Layout/Navbar';
import Sidebar from './components/Layout/Sidebar';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import ScanManagement from './pages/ScanManagement';
import ScanDetails from './pages/ScanDetails';
import IntelligentQuery from './pages/IntelligentQuery';
import Reports from './pages/Reports';
import AttackPaths from './pages/AttackPaths';
import Settings from './pages/Settings';
import LoadingSpinner from './components/UI/LoadingSpinner';

function App() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <LoadingSpinner size="large" />
      </div>
    );
  }

  if (!user) {
    return <Login />;
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <Navbar />
      <div className="flex">
        <Sidebar />
        <main className="flex-1 p-6 ml-64" style={{paddingTop: '86px'}}>
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace/>}/>
            <Route path="/dashboard" element={<Dashboard/>}/>
            <Route path="/scans" element={<ScanManagement/>}/>
            <Route path="/scans/:scanId" element={<ScanDetails/>}/>
            <Route path="/query" element={<IntelligentQuery/>}/>
            <Route path="/reports" element={<Reports/>}/>
            <Route path="/attack-paths" element={<AttackPaths/>}/>
            <Route path="/settings" element={<Settings/>}/>
            <Route path="*" element={<Navigate to="/dashboard" replace/>}/>
          </Routes>
        </main>
      </div>
    </div>
  );
}

export default App;
