import { useState, useEffect } from 'react';
import { fetchNodeData, postNodeAction } from '../services/api';

export default function NodeData() {
  const [info, setInfo] = useState(null);
  const [param, setParam] = useState('');

  useEffect(() => {
    fetchNodeData().then(setInfo).catch(console.error);
  }, []);

  const handleExecute = async (e) => {
    e.preventDefault();
    const result = await postNodeAction({ param });
    setInfo(result);
    setParam('');
  };

  return (
    <div className="p-8">
      <h2 className="text-2xl font-semibold mb-4">Node.js Backend Info</h2>

      {info ? (
        <pre className="bg-gray-100 p-4 rounded">{JSON.stringify(info, null, 2)}</pre>
      ) : (
        <p>Loading...</p>
      )}

      <form onSubmit={handleExecute} className="mt-4 flex space-x-2">
        <input
          type="text"
          value={param}
          onChange={(e) => setParam(e.target.value)}
          placeholder="Enter parameter"
          className="border rounded px-2 flex-1"
        />
        <button type="submit" className="bg-green-600 text-white px-4 rounded">
          Execute
        </button>
      </form>
    </div>
  );
}
