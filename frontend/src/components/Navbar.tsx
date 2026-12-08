import React from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { authService } from '../services/auth';
import './Navbar.css';

const Navbar: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await authService.logout();
    navigate('/login');
  };

  const isActive = (path: string) => (location.pathname === path ? 'nav-link active' : 'nav-link');

  return (
    <nav className="navbar">
      <Link to="/dashboard" className="navbar-brand">
        <span>Image Encryption-Decryption using OpenCV</span>
        <span className="badge">OpenCV 5.0</span>
      </Link>
      <div className="navbar-links">
        <Link to="/dashboard" className={isActive('/dashboard')}>Dashboard</Link>
        <Link to="/opencv" className={isActive('/opencv')}>OpenCV Cipher Lab</Link>
        <Link to="/encrypt" className={isActive('/encrypt')}>Vault Encrypt</Link>
        <Link to="/decrypt" className={isActive('/decrypt')}>Vault Decrypt</Link>
        <Link to="/history" className={isActive('/history')}>My Files</Link>
        <button type="button" onClick={handleLogout}>Logout</button>
      </div>
    </nav>
  );
};

export default Navbar;
