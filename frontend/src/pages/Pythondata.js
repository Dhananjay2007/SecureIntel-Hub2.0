import { useState, useEffect } from 'react';
import { fetchPythonData, postPythonAction } from '../services/api';

export default function PythonData() {
  const [data, setData] = useState(null);
  const [input, setInput] = useState('');

  useEffect(() => {
    fetchPythonData().then(setData).catch(console.error);
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const result = await postPythonAction({ command: input });
    setData(result);
    setInput('');
  };

  return (
    <div className="p-8">
      <h2 className="text-2xl font-semibold mb-4">Python Backend Data</h2>

      {data ? (
        <pre className="bg-gray-100 p-4 rounded">{JSON.stringify(data, null, 2)}</pre>
      ) : (
        <p>Loading...</p>
      )}

      <form onSubmit={handleSubmit} className="mt-4 flex space-x-2">
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Enter command"
          className="border rounded px-2 flex-1"
        />
        <button type="submit" className="bg-blue-600 text-white px-4 rounded">
          Send
        </button>
      </form>
    </div>
  );
}
