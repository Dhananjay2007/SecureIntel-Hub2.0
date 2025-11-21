import axios from 'axios';
import Cookies from 'js-cookie';
import toast from 'react-hot-toast';

const PYTHON_API_URL = process.env.REACT_APP_PYTHON_API_URL || 'http://localhost:8000';
const NODE_API_URL = process.env.REACT_APP_NODE_API_URL || 'http://localhost:3000';

// Create axios instances
const pythonAPI = axios.create({
  baseURL: PYTHON_API_URL,
  timeout: 30000,
});

const nodeAPI = axios.create({
  baseURL: NODE_API_URL,
  timeout: 30000,
});

// Request interceptors to add auth tokens
const addAuthHeader = (config) => {
  const token = Cookies.get('auth-token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
};

pythonAPI.interceptors.request.use(addAuthHeader);
nodeAPI.interceptors.request.use(addAuthHeader);

// Response interceptors for error handling
const handleResponseError = (error) => {
  if (error.response?.status === 401) {
    Cookies.remove('auth-token');
    Cookies.remove('auth-user');
    window.location.reload();
  }
  return Promise.reject(error);
};

pythonAPI.interceptors.response.use(response => response, handleResponseError);
nodeAPI.interceptors.response.use(response => response, handleResponseError);

// Authentication API
export const authAPI = {
  login: (credentials) => nodeAPI.post('/api/auth/login', credentials),
};

// Scan Management API
export const scanAPI = {
  initiateScan: (scanData) => nodeAPI.post('/api/scans', scanData),
  getScanResults: (scanId) => nodeAPI.get(`/api/scans/${scanId}`),
  listScans: (params = {}) => nodeAPI.get('/api/scans', { params }),
};

// Query API
export const queryAPI = {
  processQuery: (queryData) => nodeAPI.post('/api/query', queryData),
};

// Dashboard API
export const dashboardAPI = {
  getStats: () => nodeAPI.get('/api/dashboard/stats'),
};

// Reports API
export const reportsAPI = {
  generateReport: (reportData) => nodeAPI.post('/api/reports/generate', reportData),
};

// Attack Paths API
export const attackPathsAPI = {
  getAttackPaths: (assetId, maxHops = 10) =>
    nodeAPI.get(`/api/attack-paths/${assetId}`, { params: { maxHops } }),
};

// Health Check API
export const healthAPI = {
  checkPython: () => pythonAPI.get('/health'),
  checkNode: () => nodeAPI.get('/health'),
};
