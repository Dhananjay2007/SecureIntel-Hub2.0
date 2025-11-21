import React from 'react';
import { useQuery } from 'react-query';
import { healthAPI } from '../services/api';
import { CheckCircleIcon, XCircleIcon } from '@heroicons/react/24/outline';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import Badge from '../components/UI/Badge';

const Settings = () => {
  const { data: pythonHealth, isLoading: pythonLoading } = useQuery(
    'python-health',
    healthAPI.checkPython,
    { retry: false }
  );

  const { data: nodeHealth, isLoading: nodeLoading } = useQuery(
    'node-health',
    healthAPI.checkNode,
    { retry: false }
  );

  const services = [
    {
      name: 'Python Backend',
      status: pythonHealth?.data?.status === 'operational',
      loading: pythonLoading,
      details: pythonHealth?.data,
      url: process.env.REACT_APP_PYTHON_API_URL || 'http://localhost:8000'
    },
    {
      name: 'Node.js Backend',
      status: nodeHealth?.data?.status === 'healthy',
      loading: nodeLoading,
      details: nodeHealth?.data,
      url: process.env.REACT_APP_NODE_API_URL || 'http://localhost:3000'
    }
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Settings</h1>
        <p className="text-gray-600">System configuration and health monitoring</p>
      </div>

      {/* System Health */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">System Health</h2>
        <div className="space-y-4">
          {services.map((service, index) => (
            <div key={index} className="flex items-center justify-between p-4 border border-gray-200 rounded-lg">
              <div className="flex items-center space-x-3">
                {service.loading ? (
                  <LoadingSpinner size="small" />
                ) : service.status ? (
                  <CheckCircleIcon className="h-6 w-6 text-green-500" />
                ) : (
                  <XCircleIcon className="h-6 w-6 text-red-500" />
                )}
                <div>
                  <h3 className="font-medium text-gray-900">{service.name}</h3>
                  <p className="text-sm text-gray-500">{service.url}</p>
                </div>
              </div>
              <Badge variant={service.status ? 'success' : 'danger'}>
                {service.loading ? 'Checking...' : service.status ? 'Healthy' : 'Unhealthy'}
              </Badge>
            </div>
          ))}
        </div>
      </div>

      {/* Configuration */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">Configuration</h2>
        <div className="space-y-4">
          <div>
            <label className="form-label">Python API URL</label>
            <input
              type="text"
              value={process.env.REACT_APP_PYTHON_API_URL || 'http://localhost:8000'}
              className="form-input"
              readOnly
            />
          </div>
          <div>
            <label className="form-label">Node.js API URL</label>
            <input
              type="text"
              value={process.env.REACT_APP_NODE_API_URL || 'http://localhost:3000'}
              className="form-input"
              readOnly
            />
          </div>
        </div>
      </div>

      {/* About */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">About</h2>
        <div className="space-y-2">
          <p className="text-sm text-gray-600">
            <strong>Application:</strong> SecureIntel Hub
          </p>
          <p className="text-sm text-gray-600">
            <strong>Version:</strong> 1.0.0
          </p>
          <p className="text-sm text-gray-600">
            <strong>Description:</strong> NTRO Centralized Vulnerability Detection and Intelligent Query Platform
          </p>
          <p className="text-sm text-gray-600">
            <strong>Organization:</strong> National Technical Research Organisation (NTRO)
          </p>
        </div>
      </div>
    </div>
  );
};

export default Settings;
