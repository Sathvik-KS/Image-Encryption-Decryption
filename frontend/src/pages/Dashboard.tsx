import React from 'react';
import { Link } from 'react-router-dom';
import Navbar from '../components/Navbar';
import './Dashboard.css';

const Dashboard: React.FC = () => {
  return (
    <>
      <Navbar />
      <div className="container">
        <div className="card hero-card">
          <div className="badge-row">
            <span className="badge">OpenCV 5.0</span>
            <span className="badge">NumPy Vectorized Cipher</span>
            <span className="badge badge-success">AES-256-GCM + Argon2id Vault</span>
          </div>
          <h1 className="hero-title">Image Encryption-Decryption using OpenCV</h1>
          <p className="muted hero-description">
            A dual-architecture image security platform combining an OpenCV pixel-domain chaotic cipher
            (with real-time histogram, entropy, correlation, NPCR &amp; UACI cryptanalysis) and a zero-knowledge
            client-side AES-256-GCM encrypted storage vault.
          </p>
        </div>

        <div className="grid-2">
          <div className="card card-interactive">
            <h2 className="card-title">OpenCV Visual Cipher &amp; Lab</h2>
            <p className="muted">
              Encrypt images into viewable, HMAC-authenticated PNGs using OpenCV pixel permutation,
              keyed S-box substitution, and bidirectional XOR diffusion. Inspect live histograms and
              security metrics, then decrypt losslessly back to exact original pixels.
            </p>
            <div className="action-row">
              <Link to="/opencv" className="btn btn-primary">Open OpenCV Cipher Lab</Link>
            </div>
          </div>

          <div className="card card-interactive">
            <h2 className="card-title">Zero-Knowledge Encrypted Vault</h2>
            <p className="muted">
              Encrypt images entirely in your browser with Argon2id key derivation and AES-256-GCM
              authenticated containers before uploading to your private storage quota.
            </p>
            <div className="action-row">
              <Link to="/encrypt" className="btn btn-primary">Encrypt Image</Link>
              <Link to="/decrypt" className="btn">Decrypt Image</Link>
              <Link to="/history" className="btn">My Encrypted Files</Link>
            </div>
          </div>
        </div>
      </div>
    </>
  );
};

export default Dashboard;
