import React, { useState } from 'react';
import { useForm } from 'react-hook-form';
import { queryAPI } from '../services/api';
import { PaperAirplaneIcon } from '@heroicons/react/24/outline';
import LoadingSpinner from '../components/UI/LoadingSpinner';
import toast from 'react-hot-toast';

const IntelligentQuery = () => {
  const [responses, setResponses] = useState([]);
  const [loading, setLoading] = useState(false);
  const { register, handleSubmit, reset, formState: { errors } } = useForm();

  const onSubmit = async (data) => {
    setLoading(true);
    try {
      const response = await queryAPI.processQuery({
        query: data.query,
        context: data.context,
      });

      const newResponse = {
        id: Date.now(),
        query: data.query,
        ...response.data.response,
        timestamp: new Date().toISOString(),
      };

      setResponses(prev => [newResponse, ...prev]);
      reset({ query: '', context: data.context });
      toast.success('Query processed successfully');
    } catch (error) {
      toast.error('Failed to process query');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Intelligent Query</h1>
        <p className="text-gray-600">Ask questions about your security data using natural language</p>
      </div>

      {/* Query Form */}
      <div className="card p-6">
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div>
            <label className="form-label">Your Question</label>
            <textarea
              {...register('query', { required: 'Question is required' })}
              className="form-input h-24"
              placeholder="e.g., What are the critical vulnerabilities in my network? Show me attack paths to high-value assets."
            />
            {errors.query && (
              <p className="mt-1 text-sm text-red-600">{errors.query.message}</p>
            )}
          </div>

          <div>
            <label className="form-label">Context (Optional)</label>
            <input
              {...register('context')}
              className="form-input"
              placeholder="e.g., Focus on web applications, production environment"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="btn-primary flex items-center"
            >
              {loading ? (
                <LoadingSpinner size="small" className="mr-2" />
              ) : (
                <PaperAirplaneIcon className="h-5 w-5 mr-2" />
              )}
              Ask Question
            </button>
          </div>
        </form>
      </div>

      {/* Example Queries */}
      <div className="card p-6">
        <h2 className="text-lg font-medium text-gray-900 mb-4">Example Queries</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[
            "What are the most critical vulnerabilities in my network?",
            "Show me all SQL injection vulnerabilities",
            "Which assets have the highest risk score?",
            "What CVEs were discovered in the last scan?",
            "How many high-severity vulnerabilities are unpatched?",
            "Show me attack paths to critical assets"
          ].map((example, index) => (
            <button
              key={index}
              onClick={() => reset({ query: example })}
              className="text-left p-3 border border-gray-200 rounded-lg hover:bg-gray-50 text-sm"
            >
              {example}
            </button>
          ))}
        </div>
      </div>

      {/* Query Responses */}
      {responses.length > 0 && (
        <div className="space-y-4">
          <h2 className="text-lg font-medium text-gray-900">Query History</h2>
          {responses.map((response) => (
            <div key={response.id} className="card p-6">
              <div className="mb-4">
                <h3 className="font-medium text-gray-900 mb-2">Question:</h3>
                <p className="text-gray-700 bg-gray-50 p-3 rounded-lg">{response.query}</p>
              </div>

              <div className="mb-4">
                <h3 className="font-medium text-gray-900 mb-2">Answer:</h3>
                <div className="prose max-w-none">
                  <p className="text-gray-700">{response.answer}</p>
                </div>
              </div>

              {response.sources && response.sources.length > 0 && (
                <div className="mb-4">
                  <h3 className="font-medium text-gray-900 mb-2">Sources:</h3>
                  <div className="space-y-2">
                    {response.sources.map((source, index) => (
                      <div key={index} className="text-sm bg-blue-50 p-3 rounded-lg">
                        <p className="text-gray-700">{source.content}</p>
                        {source.metadata && (
                          <p className="text-gray-500 mt-1">
                            Source: {source.metadata.source}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex justify-between items-center text-sm text-gray-500">
                <span>Confidence: {Math.round((response.confidence || 0) * 100)}%</span>
                <span>{new Date(response.timestamp).toLocaleString()}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default IntelligentQuery;
