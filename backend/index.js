const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const app = express();
const port = 3001;

const pool = new Pool({
  user: process.env.POSTGRES_USER,
  host: process.env.POSTGRES_HOST,
  database: process.env.POSTGRES_DB,
  password: process.env.POSTGRES_PASSWORD,
  port: process.env.POSTGRES_PORT,
});

app.use(cors());
app.use(express.json());

const TRAFFIC_SPIKE_SIGNATURE_NAME = 'Traffic Spike Rate';

function toPositiveInt(value, fallback, max) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.min(Math.floor(parsed), max);
}

function formatSeriesRows(rows) {
  return rows.map((row) => ({
    t: row.bucket_time instanceof Date ? row.bucket_time.toISOString() : String(row.bucket_time),
    count: Number(row.count),
  }));
}

app.get('/api/blacklist', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query('SELECT * FROM blacklist ORDER BY created_at DESC, id DESC;');
    res.json(result.rows);
  } catch (err) {
    console.error('Database Error (get_blacklist):', err);
    res.status(500).json({ error: 'Failed to fetch data from the database.' });
  } finally {
    client.release();
  }
});

app.post('/api/add-to-blacklist', async (req, res) => {
  const client = await pool.connect();
  try {
    const insertQuery = 'INSERT INTO blacklist (entrytype, value) VALUES ($1, $2);';
    await client.query(insertQuery, [req.body.type, req.body.value]);
    res.sendStatus(201);
  } catch (err) {
    console.error('Database Error (add_to_blacklist):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.delete('/api/delete-all-blacklist', async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('DELETE FROM blacklist;');
    res.sendStatus(204);
  } catch (err) {
    console.error('Database Error (delete_all_blacklist):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.delete('/api/delete-from-blacklist', async (req, res) => {
  const { type, value } = req.body || {};
  if (!type || !value) {
    return res.status(400).json({ error: 'type and value are required' });
  }

  const client = await pool.connect();
  try {
    const result = await client.query(
      `DELETE FROM blacklist
       WHERE entryType = $1 AND value = $2`,
      [type, value]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Entry not found' });
    }

    res.sendStatus(204);
  } catch (err) {
    console.error('Database Error (delete_from_blacklist):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.get('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `SELECT id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds,
              created_at, updated_at
       FROM signatures
       ORDER BY CASE WHEN name = $1 THEN 0 ELSE 1 END, id DESC;`,
      [TRAFFIC_SPIKE_SIGNATURE_NAME]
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
      use_dynamic_threshold,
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

    const protocolValue = protocol && String(protocol).trim() !== '' ? String(protocol).trim() : null;
    const isEnabledValue = typeof is_enabled === 'boolean' ? is_enabled : true;
    const useDynamicThresholdValue = typeof use_dynamic_threshold === 'boolean' ? use_dynamic_threshold : false;

    const nextIdRes = await client.query('SELECT COALESCE(MAX(id), 0) + 1 AS next_id FROM signatures;');
    const nextId = nextIdRes.rows[0].next_id;

    const insertRes = await client.query(
      `INSERT INTO signatures
          (id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds)
       VALUES
          ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds;`,
      [nextId, name, protocolValue, isEnabledValue, useDynamicThresholdValue, action, tc, tw]
    );

    res.status(201).json(insertRes.rows[0]);
  } catch (err) {
    console.error('Database Error (create_signature):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.put('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const {
      id,
      name,
      protocol,
      is_enabled,
      use_dynamic_threshold,
      action,
      threshold_count,
      threshold_window_seconds,
    } = req.body || {};

    if (!id || !name || !action) {
      return res.status(400).json({ error: 'id, name and action are required' });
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

    const protocolValue = protocol && String(protocol).trim() !== '' ? String(protocol).trim() : null;
    const isEnabledValue = typeof is_enabled === 'boolean' ? is_enabled : true;
    const useDynamicThresholdValue = typeof use_dynamic_threshold === 'boolean' ? use_dynamic_threshold : false;

    const updateRes = await client.query(
      `UPDATE signatures
       SET name = $2,
           protocol = $3,
           is_enabled = $4,
           use_dynamic_threshold = $5,
           action = $6,
           threshold_count = $7,
           threshold_window_seconds = $8,
           updated_at = NOW()
       WHERE id = $1
       RETURNING id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds;`,
      [id, name, protocolValue, isEnabledValue, useDynamicThresholdValue, action, tc, tw]
    );

    if (updateRes.rowCount === 0) {
      return res.status(404).json({ error: 'Signature not found' });
    }

    res.json(updateRes.rows[0]);
  } catch (err) {
    console.error('Database Error (update_signature):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.delete('/api/signatures', async (req, res) => {
  const client = await pool.connect();
  try {
    const { id } = req.body || {};
    if (!id) {
      return res.status(400).json({ error: 'id is required' });
    }

    const existing = await client.query('SELECT name FROM signatures WHERE id = $1;', [id]);
    if (existing.rowCount === 0) {
      return res.status(404).json({ error: 'Signature not found' });
    }
    if (existing.rows[0].name === TRAFFIC_SPIKE_SIGNATURE_NAME) {
      return res.status(400).json({ error: 'Traffic Spike Rate signature cannot be deleted' });
    }

    await client.query('DELETE FROM signatures WHERE id = $1;', [id]);
    res.sendStatus(204);
  } catch (err) {
    console.error('Database Error (delete_signature):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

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

app.delete('/api/profile/email', async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('DELETE FROM profile WHERE id = 1;');
    res.sendStatus(204);
  } catch (err) {
    console.error('Database Error (delete_email):', err);
    res.status(500).json({ error: err.message, code: err.code });
  } finally {
    client.release();
  }
});

app.get('/api/dropped-packets', async (req, res) => {
  const client = await pool.connect();
  try {
    const limit = toPositiveInt(req.query.limit, 50, 500);
    const offset = Math.max(Number(req.query.offset) || 0, 0);

    const result = await client.query(
      `SELECT id,
              bucket_start,
              src_ip::text AS src_ip,
              src_mac::text AS src_mac,
              drop_count
       FROM dropped_packets
       ORDER BY bucket_start DESC, drop_count DESC, id DESC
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
    const minutes = toPositiveInt(req.query.minutes, 60, 24 * 60);
    const result = await client.query(
      `SELECT bucket_start AS bucket_time,
              SUM(drop_count)::int AS count
       FROM dropped_packets
       WHERE bucket_start >= date_trunc('minute', NOW()) - ($1 || ' minutes')::interval
       GROUP BY bucket_start
       ORDER BY bucket_start;`,
      [minutes]
    );

    res.json(formatSeriesRows(result.rows));
  } catch (err) {
    console.error('Database Error (get_dropped_series):', err);
    res.status(500).json({ error: 'Failed to fetch dropped series' });
  } finally {
    client.release();
  }
});

app.get('/api/packet-stats/series', async (req, res) => {
  const client = await pool.connect();
  try {
    const minutes = toPositiveInt(req.query.minutes, 60, 24 * 60);
    const result = await client.query(
      `SELECT bucket_start AS bucket_time,
              SUM(packet_count)::int AS count
       FROM packet_stats
       WHERE bucket_start >= date_trunc('minute', NOW()) - ($1 || ' minutes')::interval
       GROUP BY bucket_start
       ORDER BY bucket_start;`,
      [minutes]
    );

    res.json(formatSeriesRows(result.rows));
  } catch (err) {
    console.error('Database Error (get_packet_stats_series):', err);
    res.status(500).json({ error: 'Failed to fetch packet stats series' });
  } finally {
    client.release();
  }
});

app.get('/api/alerts', async (req, res) => {
  const client = await pool.connect();
  try {
    const limit = toPositiveInt(req.query.limit, 20, 200);
    const result = await client.query(
      `SELECT a.id,
              a.created_at,
              a.signature_id,
              s.name AS signature_name,
              a.alert_type,
              a.message,
              a.src_ip::text AS src_ip,
              a.src_mac::text AS src_mac,
              a.bucket_start,
              a.packet_count
       FROM alerts a
       LEFT JOIN signatures s ON s.id = a.signature_id
       ORDER BY a.created_at DESC, a.id DESC
       LIMIT $1;`,
      [limit]
    );

    res.json(result.rows);
  } catch (err) {
    console.error('Database Error (get_alerts):', err);
    res.status(500).json({ error: 'Failed to fetch alerts' });
  } finally {
    client.release();
  }
});

app.get('/api/logs', async (req, res) => {
  const client = await pool.connect();
  try {
    const limit = toPositiveInt(req.query.limit, 30, 300);
    const result = await client.query(
      `SELECT id,
              created_at,
              action_type,
              message,
              src_ip::text AS src_ip,
              src_mac::text AS src_mac,
              blacklist_type,
              blacklist_value,
              dropped_packet_bucket_id,
              alert_id
       FROM logs
       ORDER BY created_at DESC, id DESC
       LIMIT $1;`,
      [limit]
    );

    res.json(result.rows);
  } catch (err) {
    console.error('Database Error (get_logs):', err);
    res.status(500).json({ error: 'Failed to fetch logs' });
  } finally {
    client.release();
  }
});

app.listen(port, () => {
  console.log(`Backend API listening at http://localhost:${port}`);
});
