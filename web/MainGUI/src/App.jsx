import React, { useState, useEffect } from 'react';
import './App.css';

function App() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetch('http://localhost:3001/api/blacklist')
      .then(res => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return res.json();
      })
      .then(data => {
        setRows(data);
        setLoading(false);
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  }, []);

  if (loading) return <p>Loading data…</p>;
  if (error) return <p>Error: {error}</p>;
  if (rows.length === 0) return <p>No blacklist entries found.</p>;

  return (
    <div className="App">
      <h1>Blacklist</h1>
      <ul>
        {rows.map(row => (
          <li key={row.id}>
            {row.value}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default App;
