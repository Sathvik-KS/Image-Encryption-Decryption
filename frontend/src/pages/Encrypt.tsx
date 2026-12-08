import React, { useState } from 'react';
import Navbar from '../components/Navbar';
import FileDropzone from '../components/FileDropzone';
import { encrypt } from '../crypto/encrypt';
import { filesService } from '../services/files';
import './Vault.css';

const MAX_IMAGE_SIZE = 10 * 1024 * 1024;

const Encrypt: React.FC = () => {
  const [file, setFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [label, setLabel] = useState('Encrypted Image');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);

  const handleFileSelect = (selectedFile: File) => {
    if (selectedFile.size > MAX_IMAGE_SIZE) {
      setError('Image size exceeds 10 MiB limit');
      setFile(null);
      return;
    }
    setFile(selectedFile);
    setError('');
  };

  const handleEncrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !passphrase) {
      setError('Please select a file and enter a passphrase');
      return;
    }

    setLoading(true);
    setError('');
    setSuccess(false);

    try {
      const imageBytes = new Uint8Array(await file.arrayBuffer());
      const container = await encrypt({
        image: imageBytes,
        filename: file.name,
        mime: file.type || 'application/octet-stream',
        passphrase: passphrase,
      });

      const containerBlob = new Blob([container as BlobPart], { type: 'application/octet-stream' });
      const containerFile = new File([containerBlob], 'encrypted.enc');

      await filesService.uploadFile(containerFile, label);
      setSuccess(true);
      setFile(null);
      setPassphrase('');
    } catch (err: any) {
      setError(err.message || 'Encryption failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Navbar />
      <div className="container-md">
        <div className="card">
          <h2 className="card-title">Vault Encrypt (Client-Side AES-256-GCM)</h2>
          <p className="muted vault-subtitle">
            Derives an Argon2id key in-browser and uploads an authenticated .enc container.
          </p>
          <form onSubmit={handleEncrypt}>
            <div className="form-group">
              <label>Select Image</label>
              <FileDropzone
                accept="image/*"
                required
                file={file}
                hint="Any image format up to 10 MiB"
                onFileSelect={handleFileSelect}
              />
            </div>
            <div className="form-group">
              <label>Label (neutral):</label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Encryption Passphrase (separate from account password):</label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter strong passphrase"
                required
              />
            </div>
            {error && <div className="alert-error">{error}</div>}
            {success && <div className="alert-success">Image encrypted and uploaded successfully!</div>}
            <button type="submit" className="btn-primary btn-full" disabled={loading || !file}>
              {loading ? 'Encrypting & Uploading...' : 'Encrypt and Upload'}
            </button>
          </form>
        </div>
      </div>
    </>
  );
};

export default Encrypt;
