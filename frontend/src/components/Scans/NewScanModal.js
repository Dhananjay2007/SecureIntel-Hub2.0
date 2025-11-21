import React, { useState } from 'react';
import { useForm } from 'react-hook-form';
import { scanAPI } from '../../services/api';
import { XMarkIcon } from '@heroicons/react/24/outline';
import LoadingSpinner from '../UI/LoadingSpinner';
import toast from 'react-hot-toast';

const NewScanModal = ({ onClose, onScanCreated }) => {
  const [loading, setLoading] = useState(false);
  const { register, handleSubmit, formState: { errors } } = useForm();

  const scanTypes = [
    { id: 'nmap', label: 'Network Mapping (Nmap)', description: 'Port scanning and service detection' },
    { id: 'nuclei', label: 'Nuclei Templates', description: 'Vulnerability detection using templates' },
    { id: 'nikto', label: 'Web Vulnerability (Nikto)', description: 'Web application security scanning' },
    { id: 'openvas', label: 'OpenVAS', description: 'Comprehensive vulnerability assessment' },
    { id: 'nessus', label: 'Nessus', description: 'Professional vulnerability scanning' },
  ];

const onSubmit = async (data) => {
  setLoading(true);
  try {
    const targets = data.targets.split('\n').map(t => t.trim()).filter(t => t);
    const scanTypes = Object.keys(data.scanTypes).filter(key => data.scanTypes[key]);

    const response = await scanAPI.initiateScan({
      targets,
      scanTypes,
      priority: data.priority,
    });

    toast.success('Scan initiated successfully');
    onScanCreated(response.data.scanId);
    onClose(); // <--- Call this to automatically close the modal
  } catch (error) {
    toast.error('Failed to initiate scan');
  } finally {
    setLoading(false);
  }
};



  return (
    <div className="fixed inset-0 bg-gray-600 bg-opacity-50 overflow-y-auto h-full w-full z-50">
      <div className="relative top-20 mx-auto p-5 border w-full max-w-2xl shadow-lg rounded-md bg-white">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-xl font-bold text-gray-900">New Vulnerability Scan</h2>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-gray-600"
          >
            <XMarkIcon className="h-6 w-6" />
          </button>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-6">
          {/* Targets */}
          <div>
            <label className="form-label">
              Targets <span className="text-red-500">*</span>
            </label>
            <textarea
              {...register('targets', { required: 'At least one target is required' })}
              className="form-input h-24"
              placeholder="Enter IP addresses, hostnames, or CIDR ranges (one per line)"
            />
            {errors.targets && (
              <p className="mt-1 text-sm text-red-600">{errors.targets.message}</p>
            )}
          </div>

          {/* Scan Types */}
          <div>
            <label className="form-label">
              Scan Types <span className="text-red-500">*</span>
            </label>
            <div className="space-y-3">
              {scanTypes.map((scanType) => (
                <div key={scanType.id} className="flex items-start">
                  <input
                    {...register('scanTypes.nmap', { required: 'Select at least one scan type' })}
                    type="checkbox"
                    className="mt-1 h-4 w-4 text-primary-600 border-gray-300 rounded"
                    defaultChecked={scanType.id === 'nmap'}
                  />
                  <div className="ml-3">
                    <label className="text-sm font-medium text-gray-700">
                      {scanType.label}
                    </label>
                    <p className="text-xs text-gray-500">{scanType.description}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Priority */}
          <div>
            <label className="form-label">Priority</label>
            <select {...register('priority')} className="form-input">
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>

          {/* Actions */}
          <div className="flex justify-end space-x-3">
            <button
              type="button"
              onClick={onClose}
              className="btn-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading}
              className="btn-primary flex items-center"
            >
              {loading ? <LoadingSpinner size="small" className="mr-2" /> : null}
              Start Scan
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default NewScanModal;
