import React, { useEffect } from 'react';
import { useParams } from 'react-router-dom';
import { useQuery } from 'react-query';
import { scanAPI } from '../services/api';
import { useWebSocket } from '../contexts/WebSocketContext';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import Badge from '../components/UI/Badge';

const ScanDetails = () => {
  const { scanId } = useParams();
  const { joinScanRoom } = useWebSocket();

  const { data: scanData, isLoading, refetch } = useQuery(
    ['scan', scanId],
    () => scanAPI.getScanResults(scanId),
    {
      refetchInterval: 5000, // Poll every 5 seconds
    }
  );

  useEffect(() => {
    if (scanId) {
      joinScanRoom(scanId);
    }
  }, [scanId, joinScanRoom]);

  if (isLoading) {
    return (
      <div className="flex justify-center items-center h-64">
        <LoadingSpinner size="large" />
      </div>
    );
  }

  if (!scanData?.data) {
    return (
      <div className="text-center text-red-600">
        Scan not found
      </div>
    );
  }

  const scan = scanData.data;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Scan Details</h1>
        <p className="text-gray-600">Scan ID: {scanId}</p>
      </div>

      {/* Scan Overview */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">Scan Overview</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <h3 className="text-sm font-medium text-gray-500">Status</h3>
            <Badge variant={scan.status === 'completed' ? 'success' : 'warning'} size="lg">
              {scan.status}
            </Badge>
          </div>
          <div>
            <h3 className="text-sm font-medium text-gray-500">Targets</h3>
            <div className="mt-1">
              {scan.targets.map((target, index) => (
                <span key={index} className="inline-block bg-gray-100 rounded px-2 py-1 text-sm mr-2 mb-1">
                  {target}
                </span>
              ))}
            </div>
          </div>
          <div>
            <h3 className="text-sm font-medium text-gray-500">Scan Types</h3>
            <div className="mt-1">
              {scan.scan_types.map((type, index) => (
                <span key={index} className="inline-block bg-blue-100 text-blue-800 rounded px-2 py-1 text-sm mr-2 mb-1">
                  {type}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Vulnerabilities */}
      {scan.vulnerabilities && scan.vulnerabilities.length > 0 && (
        <div className="card">
          <div className="px-6 py-4 border-b border-gray-200">
            <h2 className="text-lg font-medium text-gray-900">
              Vulnerabilities Found ({scan.vulnerabilities.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                    Title
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                    Severity
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                    Target
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                    Scanner
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                    CVSS Score
                  </th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {scan.vulnerabilities.map((vuln, index) => (
                  <tr key={index} className="hover:bg-gray-50">
                    <td className="px-6 py-4 text-sm font-medium text-gray-900">
                      {vuln.title}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <Badge variant={vuln.severity?.toLowerCase()}>
                        {vuln.severity}
                      </Badge>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {vuln.target}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {vuln.scanner}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {vuln.cvss_score || 'N/A'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Assets */}
      {scan.assets && scan.assets.length > 0 && (
        <div className="card p-6">
          <h2 className="text-lg font-medium text-gray-900 mb-4">
            Assets Scanned ({scan.assets.length})
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {scan.assets.map((asset, index) => (
              <div key={index} className="border border-gray-200 rounded-lg p-4">
                <h3 className="font-medium text-gray-900">
                  {asset.hostname || asset.ip_address}
                </h3>
                <p className="text-sm text-gray-500">
                  Type: {asset.asset_type}
                </p>
                {asset.services && (
                  <p className="text-sm text-gray-500">
                    Services: {JSON.parse(asset.services).length}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default ScanDetails;
