import React, { useState } from 'react';
import { useQuery } from 'react-query';
import { scanAPI, reportsAPI } from '../services/api';
import { useForm } from 'react-hook-form';
import { DocumentArrowDownIcon } from '@heroicons/react/24/outline';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import toast from 'react-hot-toast';

const Reports = () => {
  const [generating, setGenerating] = useState(false);
  const { register, handleSubmit, watch } = useForm();

  const { data: scansData, isLoading } = useQuery(
    'completed-scans',
    () => scanAPI.listScans({ status: 'completed' })
  );

  const selectedScans = watch('selectedScans', []);
  const scans = scansData?.data?.scans || [];

  const onSubmit = async (data) => {
    if (!data.selectedScans || data.selectedScans.length === 0) {
      toast.error('Please select at least one scan');
      return;
    }

    setGenerating(true);
    try {
      const response = await reportsAPI.generateReport({
        scanIds: data.selectedScans,
        reportType: data.reportType,
        format: data.format,
      });

      toast.success('Report generated successfully');

      // In a real application, you would handle file download here
      console.log('Report generated:', response.data);

    } catch (error) {
      toast.error('Failed to generate report');
    } finally {
      setGenerating(false);
    }
  };

  if (isLoading) {
    return (
      <div className="flex justify-center items-center h-64">
        <LoadingSpinner size="large" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Reports</h1>
        <p className="text-gray-600">Generate comprehensive security assessment reports</p>
      </div>

      <div className="card p-6">
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-6">
          {/* Scan Selection */}
          <div>
            <label className="form-label">
              Select Scans to Include <span className="text-red-500">*</span>
            </label>
            <div className="max-h-64 overflow-y-auto border border-gray-200 rounded-lg">
              {scans.length === 0 ? (
                <p className="p-4 text-gray-500 text-center">
                  No completed scans available
                </p>
              ) : (
                scans.map((scan) => (
                  <div key={scan.scan_id} className="flex items-center p-3 border-b border-gray-100 last:border-b-0">
                    <input
                      {...register('selectedScans')}
                      type="checkbox"
                      value={scan.scan_id}
                      className="h-4 w-4 text-primary-600 border-gray-300 rounded"
                    />
                    <div className="ml-3 flex-1">
                      <div className="flex justify-between items-start">
                        <div>
                          <p className="text-sm font-medium text-gray-900">
                            {scan.scan_id.substring(0, 8)}...
                          </p>
                          <p className="text-xs text-gray-500">
                            Targets: {Array.isArray(scan.targets) ? scan.targets.join(', ') : scan.targets}
                          </p>
                        </div>
                        <div className="text-right">
                          <p className="text-xs text-gray-500">
                            {new Date(scan.created_at).toLocaleDateString()}
                          </p>
                        </div>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Report Type */}
          <div>
            <label className="form-label">Report Type</label>
            <select {...register('reportType')} className="form-input">
              <option value="comprehensive">Comprehensive Assessment</option>
              <option value="executive">Executive Summary</option>
              <option value="technical">Technical Details</option>
              <option value="compliance">Compliance Report</option>
            </select>
          </div>

          {/* Format */}
          <div>
            <label className="form-label">Format</label>
            <div className="flex space-x-4">
              <label className="flex items-center">
                <input
                  {...register('format')}
                  type="radio"
                  value="pdf"
                  defaultChecked
                  className="h-4 w-4 text-primary-600 border-gray-300"
                />
                <span className="ml-2 text-sm text-gray-700">PDF</span>
              </label>
              <label className="flex items-center">
                <input
                  {...register('format')}
                  type="radio"
                  value="html"
                  className="h-4 w-4 text-primary-600 border-gray-300"
                />
                <span className="ml-2 text-sm text-gray-700">HTML</span>
              </label>
              <label className="flex items-center">
                <input
                  {...register('format')}
                  type="radio"
                  value="json"
                  className="h-4 w-4 text-primary-600 border-gray-300"
                />
                <span className="ml-2 text-sm text-gray-700">JSON</span>
              </label>
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={generating || scans.length === 0}
              className="btn-primary flex items-center"
            >
              {generating ? (
                <LoadingSpinner size="small" className="mr-2" />
              ) : (
                <DocumentArrowDownIcon className="h-5 w-5 mr-2" />
              )}
              Generate Report
            </button>
          </div>
        </form>
      </div>

      {/* Report Templates Preview */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">Report Templates</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            {
              type: 'comprehensive',
              title: 'Comprehensive Assessment',
              description: 'Full technical details with executive summary, vulnerability analysis, and recommendations'
            },
            {
              type: 'executive',
              title: 'Executive Summary',
              description: 'High-level overview focusing on business impact and strategic recommendations'
            },
            {
              type: 'technical',
              title: 'Technical Details',
              description: 'In-depth technical analysis with detailed vulnerability information and remediation steps'
            },
            {
              type: 'compliance',
              title: 'Compliance Report',
              description: 'Compliance-focused report mapping findings to security frameworks and standards'
            }
          ].map((template) => (
            <div key={template.type} className="border border-gray-200 rounded-lg p-4 hover:bg-gray-50">
              <h3 className="font-medium text-gray-900 mb-2">{template.title}</h3>
              <p className="text-sm text-gray-600">{template.description}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default Reports;
