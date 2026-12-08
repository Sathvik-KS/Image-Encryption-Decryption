import api from './api';

export interface HistogramChannels {
  gray?: number[];
  red?: number[];
  green?: number[];
  blue?: number[];
  alpha?: number[];
}

export interface OpenCVReport {
  dimensions: {
    width: number;
    height: number;
    channels: number;
  };
  entropy: {
    original: number;
    encrypted: number;
  };
  correlation: {
    original: { horizontal: number; vertical: number; diagonal: number };
    encrypted: { horizontal: number; vertical: number; diagonal: number };
  };
  differential: {
    npcr: number;
    uaci: number;
  };
  histograms: {
    original: HistogramChannels;
    encrypted: HistogramChannels;
  };
}

export interface OpenCVEncryptResponse {
  encrypted_png_base64: string;
  filename: string;
  size_bytes: number;
  report: OpenCVReport;
}

export interface OpenCVDecryptResponse {
  decrypted_png_base64: string;
  filename: string;
  width: number;
  height: number;
  channels: number;
  size_bytes: number;
}

export const opencvService = {
  encryptImage: async (file: File, passphrase: string): Promise<OpenCVEncryptResponse> => {
    const formData = new FormData();
    formData.append('image', file);
    formData.append('passphrase', passphrase);
    const response = await api.post('/opencv/encrypt/', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },

  decryptImage: async (file: File, passphrase: string): Promise<OpenCVDecryptResponse> => {
    const formData = new FormData();
    formData.append('image', file);
    formData.append('passphrase', passphrase);
    const response = await api.post('/opencv/decrypt/', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },
};
