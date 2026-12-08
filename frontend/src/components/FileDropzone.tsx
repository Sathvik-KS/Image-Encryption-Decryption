import React, { useState } from 'react';
import './FileDropzone.css';

interface FileDropzoneProps {
  accept?: string;
  required?: boolean;
  file: File | null;
  hint: string;
  onFileSelect: (file: File) => void;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const FileDropzone: React.FC<FileDropzoneProps> = ({
  accept,
  required,
  file,
  hint,
  onFileSelect,
}) => {
  const [dragging, setDragging] = useState(false);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files?.[0];
    if (selected) onFileSelect(selected);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) onFileSelect(dropped);
  };

  return (
    <div
      className={`dropzone ${dragging ? 'is-dragging' : ''}`}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
    >
      <input
        className="dropzone-input"
        type="file"
        accept={accept}
        required={required && !file}
        onChange={handleChange}
      />
      <div className="dropzone-icon" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
          <polyline points="17 8 12 3 7 8" />
          <line x1="12" y1="3" x2="12" y2="15" />
        </svg>
      </div>
      <div className="dropzone-title">
        {file ? 'Click or drop to replace file' : 'Drop file here or click to browse'}
      </div>
      <div className="dropzone-hint">{hint}</div>
      {file && (
        <div className="dropzone-file-pill">
          <span>{file.name}</span>
          <span>({formatSize(file.size)})</span>
        </div>
      )}
    </div>
  );
};

export default FileDropzone;
