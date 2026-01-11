import React, { useState, useEffect } from 'react';
import './App.css';



function App() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // NEW STATE
  const [type, setType] = useState('');
  const [value, setValue] = useState('');

  const fetchData = () => {
    setLoading(true);
    fetch('http://localhost:3001/api/blacklist')
      .then(res => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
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
  };

  useEffect(() => {
    fetchData();
  }, []);


  const validateInput = () =>
  {
    if (!type || !value) {
      alert('Please choose a type and enter a value');
      return false;
    }

    switch (type) {
      case 'ip':
        if (!/^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(value))
        {
          alert('Invalid IP address format');
          return false;
        }
        break;
        
      case 'mac':
        
        if (!/^([0-9A-Fa-f]{2}:){5}([0-9A-Fa-f]{2})$/.test(value))
        {
          alert('Invalid MAC address format');
          return false;
        }
        break;
        
      case 'port':

        if (!/^\d+$/.test(value)) {
          alert('Port must be a number between 1 and 65535');
          return false;
        }

        const portNum = Number(value);
        if (portNum < 1 || portNum > 65535) {
          alert('Port must be a number between 1 and 65535');
          return false;
        }
        break;
    }

    return true;
  }
  const handleDelete = async () => 
  {
    if (!type || !value) {
      alert('Please choose a type and enter a value');
      return;

    }
    if (validateInput())
    {
      const res = await fetch('http://localhost:3001/api/delete-from-blacklist', 
      {
        method: 'DELETE',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ type, value }),
      });

      if (res.status === 404) 
      {
        alert('Entry not found');
        return;
      }

      if (!res.ok) 
      {
        alert('Failed to delete entry');
        return;
      }

      // Remove locally
      setRows(rows.filter(
        row => !(row.entrytype === type && row.value === value)
      ));

      setType('');
      setValue('');
    }

  
  };

  const deleteAll = async () => 
  {
    const res = await fetch('http://localhost:3001/api/delete-all-blacklist', 
    {
      method: 'DELETE',
    });

    fetchData();
  }
  const handleSubmit = async (e) => 
  {
    e.preventDefault();

    if (!type || !value) {
      alert('Please choose a type and enter a value');
      return;
    }
    if (validateInput())
    {
      const res = await fetch('http://localhost:3001/api/add-to-blacklist', 
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ type, value }),
      });

      if (!res.ok) 
      {
        let message = 'Unknown error';
        try {
          const data = await res.json();
          message = data.error || message;
        } catch {
          // response wasn't JSON
        }        
        alert('Failed to insert ' + message);
        return;
      }

      fetchData();
    }

    
  };

  if (loading) return <p>Loading data…</p>;
  if (error) return <p>Error: {error}</p>;

  return (
    <div className="App">
      <h1>Blacklist</h1>

      <ul>
        {rows.map(row => (
          <li key={row.id}>
            <strong>ID:</strong> {row.id} <br />
            <strong>Type:</strong> {row.entrytype} <br />
            <strong>Value:</strong> {row.value} <br />
            <strong>Created:</strong> {new Date(row.created_at).toLocaleString()}
            <hr />
          </li>
        ))}
      </ul>

      <hr />

      <h1>Insert / Delete an entry </h1>

      <form onSubmit={handleSubmit}>
        <p>
          Choose the type:
          <label>
            <input
              type="radio"
              name="entryType"
              value="ip"
              checked={type === 'ip'}
              onChange={(e) => setType(e.target.value)}
            />
            IP
          </label>

          <label>
            <input
              type="radio"
              name="entryType"
              value="mac"
              checked={type === 'mac'}
              onChange={(e) => setType(e.target.value)}
            />
            MAC
          </label>

          <label>
            <input
              type="radio"
              name="entryType"
              value="port"
              checked={type === 'port'}
              onChange={(e) => setType(e.target.value)}
            />
            Port
          </label>
        </p>

        <label>
          Enter the value:
          <input
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        </label>

        <br /><br />
        <button type="submit">Add to blacklist</button>
        <button type="button" onClick={handleDelete}>
          Delete from blacklist
        </button>

        <button type="button" onClick={deleteAll}>
          Delete all from blacklist
        </button>

      </form>
    </div>
  );
}

export default App;
