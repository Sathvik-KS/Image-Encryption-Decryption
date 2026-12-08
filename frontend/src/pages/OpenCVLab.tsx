import React, { useState } from 'react';
import Navbar from '../components/Navbar';
import FileDropzone from '../components/FileDropzone';
import HistogramChart from '../components/HistogramChart';
import { opencvService } from '../services/opencv';
import type { OpenCVDecryptResponse, OpenCVEncryptResponse } from '../services/opencv';
import './OpenCVLab.css';

const MAX_IMAGE_SIZE = 10 * 1024 * 1024;

function downloadBase64Png(base64Data: string, filename: string) {
  const byteChars = atob(base64Data);
  const byteNums = new Uint8Array(byteChars.length);
  for (let i = 0; i < byteChars.length; i++) {
    byteNums[i] = byteChars.charCodeAt(i);
  }
  const blob = new Blob([byteNums], { type: 'image/png' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

const OpenCVLab: React.FC = () => {
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt');

  const [encFile, setEncFile] = useState<File | null>(null);
  const [encPreview, setEncPreview] = useState<string | null>(null);
  const [encPassphrase, setEncPassphrase] = useState('');
  const [encLoading, setEncLoading] = useState(false);
  const [encError, setEncError] = useState('');
  const [encResult, setEncResult] = useState<OpenCVEncryptResponse | null>(null);

  const [decFile, setDecFile] = useState<File | null>(null);
  const [decPreview, setDecPreview] = useState<string | null>(null);
  const [decPassphrase, setDecPassphrase] = useState('');
  const [decLoading, setDecLoading] = useState(false);
  const [decError, setDecError] = useState('');
  const [decResult, setDecResult] = useState<OpenCVDecryptResponse | null>(null);

  const handleEncFileSelect = (file: File) => {
    if (file.size > MAX_IMAGE_SIZE) {
      setEncError('Image exceeds 10 MiB limit.');
      return;
    }
    setEncFile(file);
    setEncPreview(URL.createObjectURL(file));
    setEncResult(null);
    setEncError('');
  };

  const handleDecFileSelect = (file: File) => {
    setDecFile(file);
    setDecPreview(URL.createObjectURL(file));
    setDecResult(null);
    setDecError('');
  };

  const handleEncrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!encFile || !encPassphrase) {
      setEncError('Select an image and enter a passphrase.');
      return;
    }
    setEncLoading(true);
    setEncError('');
    try {
      const res = await opencvService.encryptImage(encFile, encPassphrase);
      setEncResult(res);
    } catch (err: any) {
      setEncError(err.response?.data?.message || err.message || 'OpenCV encryption failed.');
    } finally {
      setEncLoading(false);
    }
  };

  const handleDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!decFile || !decPassphrase) {
      setDecError('Select an OpenCV-encrypted PNG and enter its passphrase.');
      return;
    }
    setDecLoading(true);
    setDecError('');
    try {
      const res = await opencvService.decryptImage(decFile, decPassphrase);
      setDecResult(res);
    } catch (err: any) {
      setDecError(err.response?.data?.message || err.message || 'Decryption failed. Check passphrase or file integrity.');
    } finally {
      setDecLoading(false);
    }
  };

  return (
    <>
      <Navbar />
      <div className="container">
        <div className="lab-header">
          <div>
            <h1 className="lab-title">OpenCV Visual Cipher &amp; Cryptanalysis Lab</h1>
            <p className="muted lab-subtitle">
              Lossless pixel-level encryption using OpenCV + NumPy: keyed coordinate permutation, nonlinear S-box, bidirectional XOR diffusion, and HMAC-SHA256 PNG authentication.
            </p>
          </div>
          <div className="tabs">
            <button
              type="button"
              className={`tab-btn ${mode === 'encrypt' ? 'active' : ''}`}
              onClick={() => setMode('encrypt')}
            >
              Encrypt &amp; Analyze
            </button>
            <button
              type="button"
              className={`tab-btn ${mode === 'decrypt' ? 'active' : ''}`}
              onClick={() => setMode('decrypt')}
            >
              Decrypt PNG
            </button>
          </div>
        </div>

        {mode === 'encrypt' && (
          <>
            <div className="card lab-form-card">
              <form onSubmit={handleEncrypt}>
                <div className="grid-2">
                  <div className="form-group">
                    <label>Source Image</label>
                    <FileDropzone
                      accept="image/*"
                      required
                      file={encFile}
                      hint="PNG, JPG, WebP, or BMP (max 10 MiB)"
                      onFileSelect={handleEncFileSelect}
                    />
                  </div>
                  <div className="form-group">
                    <label>Encryption Passphrase (PBKDF2-HMAC-SHA256)</label>
                    <input
                      type="password"
                      value={encPassphrase}
                      onChange={(e) => setEncPassphrase(e.target.value)}
                      placeholder="Enter strong passphrase"
                      required
                    />
                  </div>
                </div>
                {encError && <div className="alert-error">{encError}</div>}
                <button type="submit" className="btn-primary" disabled={encLoading || !encFile}>
                  {encLoading ? 'Processing with OpenCV...' : 'Encrypt with OpenCV'}
                </button>
              </form>
            </div>

            {(encPreview || encResult) && (
              <div className="grid-2 lab-preview-grid">
                <div className="card">
                  <h3 className="card-title">Original Image</h3>
                  <p className="muted">
                    {encResult
                      ? `${encResult.report.dimensions.width} × ${encResult.report.dimensions.height} px (${encResult.report.dimensions.channels} ch)`
                      : 'Source preview'}
                  </p>
                  <div className="preview-box">
                    {encPreview && <img src={encPreview} alt="Original preview" />}
                  </div>
                </div>

                <div className="card">
                  <div className="lab-card-header">
                    <h3 className="card-title">Encrypted Cipher PNG</h3>
                    {encResult && (
                      <button
                        type="button"
                        className="btn-primary"
                        onClick={() => downloadBase64Png(encResult.encrypted_png_base64, encResult.filename)}
                      >
                        Download Encrypted PNG
                      </button>
                    )}
                  </div>
                  <p className="muted">
                    {encResult
                      ? `Self-contained authenticated PNG (${(encResult.size_bytes / 1024).toFixed(1)} KB)`
                      : 'Run encryption to view scrambled cipher pixels'}
                  </p>
                  <div className="preview-box">
                    {encResult ? (
                      <img
                        src={`data:image/png;base64,${encResult.encrypted_png_base64}`}
                        alt="Encrypted cipher"
                      />
                    ) : (
                      <div className="muted preview-placeholder">Waiting for encryption...</div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {encResult && (
              <>
                <div className="grid-4 metrics-grid">
                  <div className="metric-card">
                    <div className="metric-label">Shannon Entropy</div>
                    <div className="metric-value">{encResult.report.entropy.encrypted} bits</div>
                    <div className="metric-sub">Original: {encResult.report.entropy.original} bits (Ideal ~8.0)</div>
                  </div>
                  <div className="metric-card">
                    <div className="metric-label">NPCR (Avalanche)</div>
                    <div className="metric-value">{encResult.report.differential.npcr}%</div>
                    <div className="metric-sub">Target: &gt;99.6% pixel change</div>
                  </div>
                  <div className="metric-card">
                    <div className="metric-label">UACI (Intensity)</div>
                    <div className="metric-value">{encResult.report.differential.uaci}%</div>
                    <div className="metric-sub">Target: ~33.46%</div>
                  </div>
                  <div className="metric-card">
                    <div className="metric-label">Adjacent Correlation</div>
                    <div className="metric-value">{encResult.report.correlation.encrypted.horizontal}</div>
                    <div className="metric-sub">
                      Orig H: {encResult.report.correlation.original.horizontal} | V: {encResult.report.correlation.encrypted.vertical}
                    </div>
                  </div>
                </div>

                <div className="grid-2">
                  <HistogramChart
                    title="Original Channel Histogram"
                    subtitle="cv2.calcHist (64 bins)"
                    data={encResult.report.histograms.original}
                  />
                  <HistogramChart
                    title="Encrypted Channel Histogram"
                    subtitle="Uniform distribution resists statistical attack"
                    data={encResult.report.histograms.encrypted}
                  />
                </div>
              </>
            )}
          </>
        )}

        {mode === 'decrypt' && (
          <>
            <div className="card lab-form-card">
              <form onSubmit={handleDecrypt}>
                <div className="grid-2">
                  <div className="form-group">
                    <label>OpenCV-Encrypted PNG</label>
                    <FileDropzone
                      accept="image/png"
                      required
                      file={decFile}
                      hint="PNG with embedded cvEc authentication chunk"
                      onFileSelect={handleDecFileSelect}
                    />
                  </div>
                  <div className="form-group">
                    <label>Decryption Passphrase</label>
                    <input
                      type="password"
                      value={decPassphrase}
                      onChange={(e) => setDecPassphrase(e.target.value)}
                      placeholder="Enter passphrase used during encryption"
                      required
                    />
                  </div>
                </div>
                {decError && <div className="alert-error">{decError}</div>}
                <button type="submit" className="btn-primary" disabled={decLoading || !decFile}>
                  {decLoading ? 'Verifying HMAC & Decrypting...' : 'Decrypt with OpenCV'}
                </button>
              </form>
            </div>

            {(decPreview || decResult) && (
              <div className="grid-2">
                <div className="card">
                  <h3 className="card-title">Encrypted Input</h3>
                  <p className="muted">Cipher pixels uploaded for verification</p>
                  <div className="preview-box">
                    {decPreview && <img src={decPreview} alt="Encrypted input" />}
                  </div>
                </div>

                <div className="card">
                  <div className="lab-card-header">
                    <h3 className="card-title">Restored Original Image</h3>
                    {decResult && (
                      <button
                        type="button"
                        className="btn-primary"
                        onClick={() => downloadBase64Png(decResult.decrypted_png_base64, decResult.filename)}
                      >
                        Download Restored PNG
                      </button>
                    )}
                  </div>
                  <p className="muted">
                    {decResult
                      ? `HMAC verified · Lossless recovery (${decResult.width} × ${decResult.height} px)`
                      : 'Enter passphrase and decrypt to restore original image'}
                  </p>
                  <div className="preview-box">
                    {decResult ? (
                      <img
                        src={`data:image/png;base64,${decResult.decrypted_png_base64}`}
                        alt="Restored original"
                      />
                    ) : (
                      <div className="muted preview-placeholder">Waiting for decryption...</div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
};

export default OpenCVLab;
