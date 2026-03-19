const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const app = express();
// Use a port different from your React app (default 5173)
const port = 3001; 

// --- Configuration for Connecting to your Docker DB ---
const pool = new Pool({
  user: process.env.POSTGRES_USER, // Corresponds to POSTGRES_USER in docker-compose.yml
  // IMPORTANT: Use 'localhost' here because the Node API is running *outside* Docker
  host: process.env.POSTGRES_HOST, 
  database: process.env.POSTGRES_DB, // Corresponds to POSTGRES_DB
  password: process.env.POSTGRES_PASSWORD, // Corresponds to POSTGRES_PASSWORD
  port: process.env.POSTGRES_PORT, // The exposed port from your Docker container
});
// --------------------------------------------------------

// Middleware
app.use(cors()); 
app.use(express.json());

// Define the API endpoint
app.get('/api/blacklist', async (req, res) => {

    const client = await pool.connect();
    try 
    {
        // Query the database. You'll need to create this 'test_table' later.
        const result = await client.query('SELECT * FROM blacklist');
        res.json(result.rows);
    } 
    catch (err) 
    {
        console.error('Database Error:', err);
        // Send a 500 error back to the frontend
        res.status(500).json({ error: 'Failed to fetch data from the database.' });
    }
    finally
    {
        client.release();
    }
});

app.post('/api/add-to-blacklist', async (req, res) => {

    const client = await pool.connect();
    try 
    {
      const insertQuery = "INSERT INTO blacklist (entrytype, value) VALUES ($1, $2);"
      await client.query(insertQuery, [req.body.type, req.body.value]);
      res.sendStatus(201);


    }
    catch (err)
    {
      console.error('Database Error:', err);
      // Send a 500 error back to the frontend
      res.status(500).json({
        error: err.message,        // ← actual postgres error
        code: err.code,            // ← useful for UNIQUE violations etc
      });
    }
    finally
    {
        client.release();
    }

});

app.delete('/api/delete-all-blacklist', async (req, res) => {
  const client = await pool.connect();
  try {
    const deleteQuery = 'DELETE FROM blacklist;';
    await client.query(deleteQuery);
    res.sendStatus(204); // successfully deleted, no content
  } catch (err) {
    console.error('Database Error:', err);
    res.status(500).json({
      error: err.message,
      code: err.code,
    });
  } finally {
    client.release();
  }
});


app.delete('/api/delete-from-blacklist', async (req, res) => {
  const { type, value } = req.body;

  if (!type || !value) {
    return res.status(400).json({ error: 'type and value are required' });
  }

  const client = await pool.connect();
  try 
  {
    const deleteQuery = `
      DELETE FROM blacklist
      WHERE entryType = $1 AND value = $2
    ;`;

    const result = await client.query(deleteQuery, [type, value]);

    if (result.rowCount === 0) 
    {
      return res.status(404).json({ error: 'Entry not found' });
    }
    res.sendStatus(204); // successfully deleted, no content

  } catch (err) {
    console.error('Database Error:', err);

    res.status(500).json({
      error: err.message,        // ← actual postgres error
      code: err.code,            // ← useful for UNIQUE violations etc
    });

  } finally {
    client.release();
  }
});

// -----------------------
// Signatures API (CRUD)
// -----------------------

app.get('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `SELECT id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds,
              created_at, updated_at
       FROM signatures
       ORDER BY id DESC;`
    );
    res.json(result.rows);
  } catch (err) {
    console.error('Database Error (get_signatures):', err);
    res.status(500).json({ error: 'Failed to fetch signatures' });
  } finally {
    client.release();
  }
});

app.post('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const {
      name,
      protocol,
      is_enabled,
      action,
      threshold_count,
      threshold_window_seconds,
    } = req.body || {};

    if (!name || !action) {
      return res.status(400).json({ error: 'name and action are required' });
    }

    const allowedActions = ['ALERT', 'BLOCK', 'DROP', 'LOG'];
    if (!allowedActions.includes(action)) {
      return res.status(400).json({ error: 'Invalid action' });
    }

    const tc = Number(threshold_count);
    const tw = Number(threshold_window_seconds);
    if (!Number.isFinite(tc) || tc < 1 || !Number.isFinite(tw) || tw < 1) {
      return res.status(400).json({ error: 'threshold_count and threshold_window_seconds must be >= 1' });
    }

    // Table allows NULL protocol for "match all"
    const protocolValue = protocol && String(protocol).trim() !== '' ? String(protocol).trim() : null;

    const isEnabledValue = typeof is_enabled === 'boolean' ? is_enabled : true;

    const nextIdRes = await client.query(
      'SELECT COALESCE(MAX(id), 0) + 1 AS next_id FROM signatures;'
    );
    const nextId = nextIdRes.rows[0].next_id;

    const insertRes = await client.query(
      `INSERT INTO signatures
          (id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds)
       VALUES
          ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id, name, protocol, is_enabled, action, threshold_count, threshold_window_seconds;`,
      [nextId, name, protocolValue, isEnabledValue, action, tc, tw]
    );

    res.status(201).json(insertRes.rows[0]);
  } catch (err) {
    console.error('Database Error (create_signature):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.delete('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const { id } = req.body || {};
    if (!id) return res.status(400).json({ error: 'id is required' });

    const deleteRes = await client.query(
      'DELETE FROM signatures WHERE id = $1 RETURNING id;',
      [id]
    );

    if (deleteRes.rowCount === 0) {
      return res.status(404).json({ error: 'Signature not found' });
    }

    res.sendStatus(204);
  } catch (err) {
    console.error('Database Error (delete_signature):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

// -----------------------
// Profile email API
// -----------------------

app.get('/api/profile/email', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query('SELECT email FROM profile WHERE id = 1;');
    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Profile email not configured' });
    }
    res.json({ email: result.rows[0].email });
  } catch (err) {
    console.error('Database Error (get_email):', err);
    res.status(500).json({ error: 'Failed to fetch email' });
  } finally {
    client.release();
  }
});

app.put('/api/profile/email', async (req, res) => {
  const client = await pool.connect();
  try {
    const { email } = req.body || {};
    if (!email || String(email).trim() === '') {
      return res.status(400).json({ error: 'email is required' });
    }

    const upsertRes = await client.query(
      `INSERT INTO profile (id, email)
       VALUES (1, $1)
       ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email
       RETURNING email;`,
      [String(email).trim()]
    );

    res.json({ email: upsertRes.rows[0].email });
  } catch (err) {
    console.error('Database Error (upsert_email):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

// -----------------------
// Dropped packets API
// -----------------------

app.get('/api/dropped-packets', async (req, res) => {
  const client = await pool.connect();
  try {
    const limit = Math.min(Number(req.query.limit) || 200, 1000);
    const offset = Math.max(Number(req.query.offset) || 0, 0);

    const result = await client.query(
      `SELECT id,
              dropped_at,
              src_ip::text AS src_ip
       FROM dropped_packets
       ORDER BY dropped_at DESC
       LIMIT $1 OFFSET $2;`,
      [limit, offset]
    );

    res.json(result.rows);
  } catch (err) {
    console.error('Database Error (get_dropped_packets):', err);
    res.status(500).json({ error: 'Failed to fetch dropped packets' });
  } finally {
    client.release();
  }
});

app.get('/api/dropped-packets/series', async (req, res) => {
  const client = await pool.connect();
  try {
    const minutes = Math.min(Number(req.query.minutes) || 60, 24 * 60);
    const bucket = req.query.bucket || 'minute';

    if (bucket !== 'minute') {
      return res.status(400).json({ error: 'Only bucket=minute is supported' });
    }

    const result = await client.query(
      `SELECT date_trunc('minute', dropped_at) AS bucket_time,
              COUNT(*)::int AS count
       FROM dropped_packets
       WHERE dropped_at >= NOW() - ($1 || ' minutes')::interval
       GROUP BY bucket_time
       ORDER BY bucket_time;`,
      [minutes]
    );

    // bucket_time is a timestamp; convert to ISO strings for the frontend
    const series = result.rows.map((r) => ({
      t: r.bucket_time instanceof Date ? r.bucket_time.toISOString() : String(r.bucket_time),
      count: r.count,
    }));

    res.json(series);
  } catch (err) {
    console.error('Database Error (get_dropped_series):', err);
    res.status(500).json({ error: 'Failed to fetch dropped series' });
  } finally {
    client.release();
  }
});

app.listen(port, () => {
  console.log(`✅ Backend API listening at http://localhost:${port}`);
});

