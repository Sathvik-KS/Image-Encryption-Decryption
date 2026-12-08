import React, { useState } from 'react';
import Navbar from '../components/Navbar';
import FileDropzone from '../components/FileDropzone';
import { decrypt } from '../crypto/encrypt';
import './Vault.css';

const Decrypt: React.FC = () => {
  const [file, setFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleFileSelect = (selectedFile: File) => {
    setFile(selectedFile);
    setError('');
  };

  const handleDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !passphrase) {
      setError('Please select a file and enter a passphrase');
      return;
    }

    setLoading(true);
    setError('');

    try {
      const containerBytes = new Uint8Array(await file.arrayBuffer());
      const result = await decrypt(containerBytes, passphrase);

      const blob = new Blob([result.image as BlobPart], { type: result.mime });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = result.filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch {
      setError('Decryption failed: wrong passphrase or tampered file');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Navbar />
      <div className="container-md">
        <div className="card">
          <h2 className="card-title">Vault Decrypt (.enc Container)</h2>
          <p className="muted vault-subtitle">
            Decrypt an AES-256-GCM .enc container locally in your browser and restore the original image.
          </p>
          <form onSubmit={handleDecrypt}>
            <div className="form-group">
              <label>Select Encrypted Container</label>
              <FileDropzone
                accept=".enc,application/octet-stream"
                required
                file={file}
                hint="Select a .enc container downloaded from your vault"
                onFileSelect={handleFileSelect}
              />
            </div>
            <div className="form-group">
              <label>Encryption Passphrase:</label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter passphrase used for encryption"
                required
              />
            </div>
            {error && <div className="alert-error">{error}</div>}
            <button type="submit" className="btn-primary btn-full" disabled={loading || !file}>
              {loading ? 'Decrypting...' : 'Decrypt and Download'}
            </button>
          </form>
        </div>
      </div>
    </>
  );
};

export default Decrypt;
