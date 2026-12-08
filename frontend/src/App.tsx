import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Login from './pages/Login';
import Register from './pages/Register';
import Dashboard from './pages/Dashboard';
import OpenCVLab from './pages/OpenCVLab';
import Encrypt from './pages/Encrypt';
import Decrypt from './pages/Decrypt';
import History from './pages/History';
import { authService } from './services/auth';
import './styles/tokens.css';
import './styles/global.css';

const PrivateRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  return authService.isAuthenticated() ? <>{children}</> : <Navigate to="/login" />;
};

function App() {
  return (
    <Router>
      <div className="app-shell">
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/dashboard" element={<PrivateRoute><Dashboard /></PrivateRoute>} />
          <Route path="/opencv" element={<PrivateRoute><OpenCVLab /></PrivateRoute>} />
          <Route path="/encrypt" element={<PrivateRoute><Encrypt /></PrivateRoute>} />
          <Route path="/decrypt" element={<PrivateRoute><Decrypt /></PrivateRoute>} />
          <Route path="/history" element={<PrivateRoute><History /></PrivateRoute>} />
          <Route path="/" element={<Navigate to="/dashboard" />} />
        </Routes>
      </div>
    </Router>
  );
}

export default App;
