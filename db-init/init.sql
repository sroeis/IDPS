CREATE TABLE IF NOT EXISTS blacklist (
    id SERIAL PRIMARY KEY,

    -- what type of thing is blocked: 'ip', 'mac', or 'port'
    entry_type VARCHAR(10) NOT NULL CHECK (entry_type IN ('ip', 'mac', 'port')),

    -- actual value stored; for ports you still store them as text
    value TEXT NOT NULL,

    -- optional: when it was blocked
    created_at TIMESTAMP DEFAULT NOW(),

    -- ensure you don't insert duplicates
    UNIQUE (entry_type, value)
);

INSERT INTO blacklist(entry_type, value) VALUES
('ip', '192.168.255.123');