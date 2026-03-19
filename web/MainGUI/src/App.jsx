import React, { useState, useEffect } from 'react';
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';
import './App.css';



function App() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Signatures UI state
  const [signatures, setSignatures] = useState([]);
  const [signaturesLoading, setSignaturesLoading] = useState(true);
  const [signatureForm, setSignatureForm] = useState({
    name: '',
    protocol: '', // empty string => match all
    is_enabled: true,
    action: 'ALERT',
    threshold_count: 1,
    threshold_window_seconds: 60,
  });

  // Profile email UI state
  const [email, setEmail] = useState('');
  const [emailLoading, setEmailLoading] = useState(true);

  // Dropped packets UI state
  const [droppedRows, setDroppedRows] = useState([]);
  const [droppedRowsLoading, setDroppedRowsLoading] = useState(true);
  const [droppedOffset, setDroppedOffset] = useState(0);
  const droppedLimit = 200;

  const [droppedSeries, setDroppedSeries] = useState([]);
  const [droppedSeriesLoading, setDroppedSeriesLoading] = useState(true);
  const seriesMinutes = 60;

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

  const fetchSignatures = () => {
    setSignaturesLoading(true);
    fetch('http://localhost:3001/api/signatures')
      .then(res => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then(data => {
        setSignatures(data);
        setSignaturesLoading(false);
      })
      .catch(err => {
        console.error('Failed to fetch signatures:', err);
        setSignaturesLoading(false);
      });
  };

  const fetchEmail = () => {
    setEmailLoading(true);
    fetch('http://localhost:3001/api/profile/email')
      .then(res => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then(data => {
        setEmail(data.email || '');
        setEmailLoading(false);
      })
      .catch(err => {
        console.error('Failed to fetch email:', err);
        setEmailLoading(false);
      });
  };

  const fetchDroppedRows = (offsetToFetch) => {
    setDroppedRowsLoading(true);
    fetch(`http://localhost:3001/api/dropped-packets?limit=${droppedLimit}&offset=${offsetToFetch}`)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        setDroppedRows((prev) => (offsetToFetch === 0 ? data : [...prev, ...data]));
        setDroppedRowsLoading(false);
      })
      .catch((err) => {
        console.error('Failed to fetch dropped rows:', err);
        setDroppedRowsLoading(false);
      });
  };

  const fetchDroppedSeries = () => {
    setDroppedSeriesLoading(true);
    fetch(`http://localhost:3001/api/dropped-packets/series?minutes=${seriesMinutes}&bucket=minute`)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        setDroppedSeries(data || []);
        setDroppedSeriesLoading(false);
      })
      .catch((err) => {
        console.error('Failed to fetch dropped series:', err);
        setDroppedSeriesLoading(false);
      });
  };

  useEffect(() => {
    fetchData();
    fetchSignatures();
    fetchEmail();
    fetchDroppedSeries();
    fetchDroppedRows(0);

    const intervalId = setInterval(() => {
      fetchDroppedSeries();
    }, 5000);

    return () => clearInterval(intervalId);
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

  // -----------------------
  // Signatures handlers
  // -----------------------

  const addSignature = async (e) => {
    e.preventDefault();

    const {
      name,
      protocol,
      is_enabled,
      action,
      threshold_count,
      threshold_window_seconds,
    } = signatureForm;

    if (!name || !action) {
      alert('Signature name and action are required.');
      return;
    }

    const res = await fetch('http://localhost:3001/api/signatures', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        protocol, // backend converts '' to NULL
        is_enabled,
        action,
        threshold_count: Number(threshold_count),
        threshold_window_seconds: Number(threshold_window_seconds),
      }),
    });

    if (!res.ok) {
      let message = 'Unknown error';
      try {
        const data = await res.json();
        message = data.error || message;
      } catch {
        // ignore
      }
      alert('Failed to insert signature: ' + message);
      return;
    }

    setSignatureForm({
      name: '',
      protocol: '',
      is_enabled: true,
      action: 'ALERT',
      threshold_count: 1,
      threshold_window_seconds: 60,
    });
    fetchSignatures();
  };

  const deleteSignature = async (id) => {
    const res = await fetch('http://localhost:3001/api/signatures', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });

    if (!res.ok) {
      alert('Failed to delete signature');
      return;
    }
    fetchSignatures();
  };

  // -----------------------
  // Email handlers
  // -----------------------

  const saveEmail = async () => {
    const trimmed = String(email).trim();
    if (!trimmed) {
      alert('Email cannot be empty');
      return;
    }

    const res = await fetch('http://localhost:3001/api/profile/email', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: trimmed }),
    });

    if (!res.ok) {
      alert('Failed to save email');
      return;
    }

    alert('Email saved');
    fetchEmail();
  };

  const loadMoreDropped = () => {
    const nextOffset = droppedOffset + droppedLimit;
    setDroppedOffset(nextOffset);
    fetchDroppedRows(nextOffset);
  };

  const formatDroppedChartTime = (iso) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  if (error) return <p>Error: {error}</p>;

  return (
    <div className="App">
      <h1>Blacklist</h1>

      {loading ? (
        <p>Loading blacklist…</p>
      ) : (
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
      )}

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

      <hr />

      <h1>Signatures</h1>
      {signaturesLoading ? (
        <p>Loading signatures…</p>
      ) : (
        <ul>
          {signatures.map((sig) => (
            <li key={sig.id}>
              <strong>ID:</strong> {sig.id} <br />
              <strong>Name:</strong> {sig.name} <br />
              <strong>Protocol:</strong> {sig.protocol || 'ALL'} <br />
              <strong>Action:</strong> {sig.action} <br />
              <strong>Enabled:</strong> {sig.is_enabled ? 'true' : 'false'} <br />
              <strong>Threshold:</strong> {sig.threshold_count} / {sig.threshold_window_seconds}s <br />
              <button type="button" onClick={() => deleteSignature(sig.id)}>
                Delete
              </button>
              <hr />
            </li>
          ))}
        </ul>
      )}

      <form onSubmit={addSignature}>
        <h2>Add signature</h2>
        <label>
          Name:
          <input
            type="text"
            value={signatureForm.name}
            onChange={(e) => setSignatureForm((s) => ({ ...s, name: e.target.value }))}
          />
        </label>

        <div style={{ marginTop: 10 }}>
          <label>
            Protocol:
            <select
              value={signatureForm.protocol}
              onChange={(e) => setSignatureForm((s) => ({ ...s, protocol: e.target.value }))}
            >
              <option value="">ALL</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
              <option value="ARP">ARP</option>
            </select>
          </label>
        </div>

        <div style={{ marginTop: 10 }}>
          <label>
            Action:
            <select
              value={signatureForm.action}
              onChange={(e) => setSignatureForm((s) => ({ ...s, action: e.target.value }))}
            >
              <option value="ALERT">ALERT</option>
              <option value="BLOCK">BLOCK</option>
              <option value="DROP">DROP</option>
              <option value="LOG">LOG</option>
            </select>
          </label>
        </div>

        <div style={{ marginTop: 10 }}>
          <label>
            Enabled:
            <input
              type="checkbox"
              checked={signatureForm.is_enabled}
              onChange={(e) => setSignatureForm((s) => ({ ...s, is_enabled: e.target.checked }))}
            />
          </label>
        </div>

        <div style={{ marginTop: 10 }}>
          <label>
            Threshold Count:
            <input
              type="number"
              min={1}
              value={signatureForm.threshold_count}
              onChange={(e) => setSignatureForm((s) => ({ ...s, threshold_count: e.target.value }))}
            />
          </label>
        </div>

        <div style={{ marginTop: 10 }}>
          <label>
            Threshold Window (seconds):
            <input
              type="number"
              min={1}
              value={signatureForm.threshold_window_seconds}
              onChange={(e) => setSignatureForm((s) => ({ ...s, threshold_window_seconds: e.target.value }))}
            />
          </label>
        </div>

        <button type="submit" style={{ marginTop: 10 }}>
          Add
        </button>
      </form>

      <hr />

      <h1>Email</h1>
      {emailLoading ? (
        <p>Loading email…</p>
      ) : (
        <div>
          <label>
            Alert Email:
            <input type="text" value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <div style={{ marginTop: 10 }}>
            <button type="button" onClick={saveEmail}>
              Save
            </button>
          </div>
        </div>
      )}

      <hr />

      <div style={{ display: 'flex', gap: 20, alignItems: 'flex-start' }}>
        <div style={{ flex: 1, minWidth: 320 }}>
          <h1>Dropped Packets</h1>
          <h2 style={{ marginTop: 0 }}>Recent</h2>

          {droppedRowsLoading ? (
            <p>Loading dropped packets…</p>
          ) : (
            <ul>
              {droppedRows.map((row) => (
                <li key={row.id}>
                  <strong>Time:</strong> {new Date(row.dropped_at).toLocaleString()} <br />
                  <strong>Src IP:</strong> {row.src_ip} <br />
                  <hr />
                </li>
              ))}
            </ul>
          )}

          <button
            type="button"
            onClick={loadMoreDropped}
            style={{ marginTop: 10 }}
            disabled={droppedRowsLoading}
          >
            Load more
          </button>
        </div>

        <div style={{ flex: 1.6, minWidth: 420 }}>
          <h1>Dropped Packets Graph</h1>
          <h2 style={{ marginTop: 0 }}>Last {seriesMinutes} minutes</h2>

          {droppedSeriesLoading ? (
            <p>Loading chart…</p>
          ) : (
            <div style={{ width: '100%', height: 320 }}>
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={droppedSeries}>
                  <XAxis dataKey="t" tickFormatter={formatDroppedChartTime} />
                  <YAxis allowDecimals={false} />
                  <Tooltip
                    labelFormatter={(v) => formatDroppedChartTime(v)}
                    formatter={(value) => [value, 'drops']}
                  />
                  <Line type="monotone" dataKey="count" stroke="#4f46e5" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default App;
