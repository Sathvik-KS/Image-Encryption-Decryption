import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import Navbar from '../components/Navbar';
import { filesService } from '../services/files';
import type { EncryptedFile } from '../services/files';
import './Vault.css';

const History: React.FC = () => {
  const [files, setFiles] = useState<EncryptedFile[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const loadFiles = async () => {
      try {
        const data = await filesService.listFiles();
        setFiles(data);
      } catch {
        setError('Failed to load files');
      } finally {
        setLoading(false);
      }
    };
    loadFiles();
  }, []);

  const handleDownload = async (fileId: string) => {
    try {
      const blob = await filesService.downloadFile(fileId);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${fileId}.enc`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch {
      alert('Failed to download file');
    }
  };

  const handleDelete = async (fileId: string) => {
    if (!confirm('Are you sure you want to delete this encrypted file?')) return;

    try {
      await filesService.deleteFile(fileId);
      setFiles(files.filter((f) => f.id !== fileId));
    } catch {
      alert('Failed to delete file');
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <>
      <Navbar />
      <div className="container">
        <div className="card">
          <h2 className="card-title">Encrypted Files History</h2>
          <p className="muted">Stored zero-knowledge .enc containers in your private vault.</p>

          {loading && <p className="muted">Loading...</p>}
          {error && <div className="alert-error">{error}</div>}

          {!loading && files.length === 0 && (
            <p className="muted">
              No encrypted files yet. <Link to="/encrypt">Encrypt your first image</Link>
            </p>
          )}

          {files.length > 0 && (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Size</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {files.map((file) => (
                  <tr key={file.id}>
                    <td>{file.label}</td>
                    <td>{formatBytes(file.container_size)}</td>
                    <td>{new Date(file.created_at).toLocaleString()}</td>
                    <td>
                      <div className="table-actions">
                        <button type="button" onClick={() => handleDownload(file.id)}>Download</button>
                        <button type="button" className="btn-danger" onClick={() => handleDelete(file.id)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
};

export default History;
