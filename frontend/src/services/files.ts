import api from './api';

export interface EncryptedFile {
  id: string;
  label: string;
  container_size: number;
  created_at: string;
}

export const filesService = {
  listFiles: async (): Promise<EncryptedFile[]> => {
    const response = await api.get('/files/');
    return response.data;
  },

  uploadFile: async (file: File, label?: string): Promise<EncryptedFile> => {
    const formData = new FormData();
    formData.append('file', file);
    if (label) formData.append('label', label);
    
    const response = await api.post('/files/upload/', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return response.data;
  },

  downloadFile: async (fileId: string): Promise<Blob> => {
    const response = await api.get(`/files/${fileId}/download/`, {
      responseType: 'blob',
    });
    return response.data;
  },

  deleteFile: async (fileId: string): Promise<void> => {
    await api.delete(`/files/${fileId}/`);
  },
};
