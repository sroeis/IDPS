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

app.listen(port, () => {
  console.log(`✅ Backend API listening at http://localhost:${port}`);
});

app.post('/api/add-to-blacklist', async (req, res) => {

    const client = await pool.connect();
    try 
    {
      
});