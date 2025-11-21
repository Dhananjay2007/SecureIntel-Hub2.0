import React, { useState } from 'react';
import { useQuery } from 'react-query';
import { attackPathsAPI, dashboardAPI } from '../services/api';
import { MagnifyingGlassIcon } from '@heroicons/react/24/outline';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import Badge from '../components/UI/Badge';

const AttackPaths = () => {
  const [selectedAsset, setSelectedAsset] = useState('');
  const [maxHops, setMaxHops] = useState(10);

  const { data: statsData } = useQuery('dashboard-stats', dashboardAPI.getStats);
  const topTargets = statsData?.data?.top_targets || [];

  const { data: attackPathsData, isLoading, refetch } = useQuery(
    ['attack-paths', selectedAsset],
    () => attackPathsAPI.getAttackPaths(selectedAsset, maxHops),
    {
      enabled: !!selectedAsset,
    }
  );

  const handleAnalyze = () => {
    if (selectedAsset) {
      refetch();
    }
  };

  const getRiskColor = (riskScore) => {
    if (riskScore >= 80) return 'text-red-600 bg-red-50';
    if (riskScore >= 60) return 'text-orange-600 bg-orange-50';
    if (riskScore >= 40) return 'text-yellow-600 bg-yellow-50';
    return 'text-green-600 bg-green-50';
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Attack Path Analysis</h1>
        <p className="text-gray-600">Analyze potential attack paths to critical assets</p>
      </div>

      {/* Analysis Form */}
      <div className="card p-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="form-label">Target Asset</label>
            <select
              value={selectedAsset}
              onChange={(e) => setSelectedAsset(e.target.value)}
              className="form-input"
            >
              <option value="">Select an asset</option>
              {topTargets.map((target, index) => (
                <option key={index} value={target.target}>
                  {target.target} ({target.count} vulnerabilities)
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="form-label">Max Hops</label>
            <input
              type="number"
              min="1"
              max="20"
              value={maxHops}
              onChange={(e) => setMaxHops(parseInt(e.target.value))}
              className="form-input"
            />
          </div>
          <div className="flex items-end">
            <button
              onClick={handleAnalyze}
              disabled={!selectedAsset || isLoading}
              className="btn-primary flex items-center w-full"
            >
              {isLoading ? (
                <LoadingSpinner size="small" className="mr-2" />
              ) : (
                <MagnifyingGlassIcon className="h-5 w-5 mr-2" />
              )}
              Analyze
            </button>
          </div>
        </div>
      </div>

      {/* Attack Paths Results */}
      {attackPathsData?.data?.attack_paths && (
        <div className="space-y-4">
          <h2 className="text-lg font-medium text-gray-900">
            Attack Paths to {selectedAsset} ({attackPathsData.data.attack_paths.length} found)
          </h2>

          {attackPathsData.data.attack_paths.map((path, index) => (
            <div key={path.path_id || index} className="card p-6">
              <div className="flex justify-between items-start mb-4">
                <div>
                  <h3 className="text-lg font-medium text-gray-900">
                    Path {index + 1}: {path.source_asset} → {path.target_asset}
                  </h3>
                  <p className="text-sm text-gray-500">
                    {path.path_length} hops • {path.estimated_time_to_compromise}
                  </p>
                </div>
                <div className={`px-3 py-1 rounded-full text-sm font-medium ${getRiskColor(path.risk_score)}`}>
                  Risk Score: {path.risk_score}/100
                </div>
              </div>

              {/* Attack Steps */}
              <div className="space-y-3 mb-4">
                <h4 className="font-medium text-gray-900">Attack Steps:</h4>
                {path.steps.map((step, stepIndex) => (
                  <div key={stepIndex} className="flex items-start space-x-3 p-3 bg-gray-50 rounded-lg">
                    <div className="flex-shrink-0 w-6 h-6 bg-primary-600 text-white rounded-full flex items-center justify-center text-xs font-medium">
                      {step.step}
                    </div>
                    <div className="flex-1">
                      <p className="text-sm font-medium text-gray-900">{step.action}</p>
                      <div className="flex items-center space-x-2 mt-1">
                        <Badge variant="primary" size="sm">{step.technique}</Badge>
                        <span className="text-xs text-gray-500">
                          Likelihood: {step.likelihood}
                        </span>
                      </div>
                      {step.vulnerability && (
                        <p className="text-xs text-gray-600 mt-1">
                          Vulnerability: {step.vulnerability}
                        </p>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* MITRE ATT&CK Techniques */}
              {path.techniques && path.techniques.length > 0 && (
                <div className="mb-4">
                  <h4 className="font-medium text-gray-900 mb-2">MITRE ATT&CK Techniques:</h4>
                  <div className="flex flex-wrap gap-2">
                    {path.techniques.map((technique, techIndex) => (
                      <Badge key={techIndex} variant="warning" size="sm">
                        {technique}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* Mitigation */}
              {path.mitigation && (
                <div className="p-3 bg-green-50 rounded-lg">
                  <h4 className="font-medium text-green-900 mb-1">Recommended Mitigation:</h4>
                  <p className="text-sm text-green-700">{path.mitigation}</p>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* No Results */}
      {selectedAsset && attackPathsData?.data?.attack_paths?.length === 0 && (
        <div className="card p-6 text-center">
          <p className="text-gray-500">No attack paths found for the selected asset.</p>
        </div>
      )}
    </div>
  );
};

export default AttackPaths;
