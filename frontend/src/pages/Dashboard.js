import React from 'react';
import { useQuery } from 'react-query';
import { dashboardAPI } from '../services/api';
import {
  ShieldCheckIcon,
  ExclamationTriangleIcon,
  MagnifyingGlassIcon,
  DocumentTextIcon,
} from '@heroicons/react/24/outline';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import Badge from '../components/UI/Badge';

const Dashboard = () => {
  const { data: stats, isLoading, error } = useQuery(
    'dashboard-stats',
    dashboardAPI.getStats,
    {
      refetchInterval: 30000, // Refresh every 30 seconds
    }
  );

  if (isLoading) {
    return (
      <div className="flex justify-center items-center h-64">
        <LoadingSpinner size="large" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="text-center text-red-600">
        Failed to load dashboard data
      </div>
    );
  }

  const dashboardCards = [
    {
      title: 'Total Scans',
      value: stats?.total_scans || 0,
      icon: MagnifyingGlassIcon,
      color: 'bg-blue-500',
    },
    {
      title: 'Total Vulnerabilities',
      value: stats?.total_vulnerabilities || 0,
      icon: ExclamationTriangleIcon,
      color: 'bg-red-500',
    },
    {
      title: 'Assets Scanned',
      value: stats?.top_targets?.length || 0,
      icon: ShieldCheckIcon,
      color: 'bg-green-500',
    },
    {
      title: 'Recent Activity',
      value: stats?.recent_scans || 0,
      icon: DocumentTextIcon,
      color: 'bg-purple-500',
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Dashboard</h1>
        <p className="text-gray-600">Overview of your security assessment activities</p>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {dashboardCards.map((card, index) => (
          <div key={index} className="card p-6">
            <div className="flex items-center">
              <div className={`p-3 rounded-lg ${card.color}`}>
                <card.icon className="h-6 w-6 text-white" />
              </div>
              <div className="ml-4">
                <h3 className="text-sm font-medium text-gray-500">{card.title}</h3>
                <p className="text-2xl font-bold text-gray-900">{card.value}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Vulnerability Severity Breakdown */}
      {stats?.vulnerabilities_by_severity && (
        <div className="card p-6">
          <h2 className="text-lg font-medium text-gray-900 mb-4">
            Vulnerability Severity Breakdown
          </h2>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            {Object.entries(stats.vulnerabilities_by_severity).map(([severity, count]) => (
              <div key={severity} className="text-center">
                <Badge variant={severity} size="lg">
                  {severity.charAt(0).toUpperCase() + severity.slice(1)}
                </Badge>
                <p className="text-2xl font-bold text-gray-900 mt-2">{count}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Recent Scans */}
      {stats?.scans_by_status && (
        <div className="card p-6">
          <h2 className="text-lg font-medium text-gray-900 mb-4">Scan Status</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {Object.entries(stats.scans_by_status).map(([status, count]) => (
              <div key={status} className="text-center p-4 bg-gray-50 rounded-lg">
                <p className="text-sm font-medium text-gray-500 uppercase">
                  {status}
                </p>
                <p className="text-2xl font-bold text-gray-900">{count}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Top Targets */}
      {stats?.top_targets && stats.top_targets.length > 0 && (
        <div className="card p-6">
          <h2 className="text-lg font-medium text-gray-900 mb-4">Top Targets</h2>
          <div className="space-y-3">
            {stats.top_targets.slice(0, 5).map((target, index) => (
              <div key={index} className="flex justify-between items-center">
                <span className="text-sm text-gray-900">{target.target}</span>
                <Badge variant="primary">{target.count} vulnerabilities</Badge>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default Dashboard;
