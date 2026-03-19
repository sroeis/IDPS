CREATE TABLE IF NOT EXISTS blacklist (
    id SERIAL PRIMARY KEY,

    -- what type of thing is blocked: 'ip', 'mac', or 'port'
    entryType VARCHAR(10) NOT NULL CHECK (entryType IN ('ip', 'mac', 'port')),

    -- actual value stored; for ports you still store them as text
    value TEXT NOT NULL,

    -- optional: when it was blocked
    created_at TIMESTAMP DEFAULT NOW(),

    -- ensure you don't insert duplicates
    UNIQUE (entryType, value)
);

CREATE OR REPLACE FUNCTION notify_blacklist()
RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM pg_notify(
            'blacklist_update',
            'ADD:' || NEW.entrytype || ':' || NEW.value
        );
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM pg_notify(
            'blacklist_update',
            'DEL:' || OLD.entrytype || ':' || OLD.value
        );
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;


CREATE TRIGGER blacklist_notify
AFTER INSERT OR DELETE ON blacklist
FOR EACH ROW EXECUTE FUNCTION notify_blacklist();


-- Signatures table for attack detection rules
CREATE TABLE IF NOT EXISTS signatures (
    id INTEGER PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    protocol VARCHAR(10),  -- 'TCP', 'UDP', 'ICMP', 'ARP', or NULL for all
    is_enabled BOOLEAN DEFAULT true,
    action VARCHAR(20) DEFAULT 'ALERT' CHECK (action IN ('ALERT', 'BLOCK', 'DROP', 'LOG')),
    threshold_count INTEGER DEFAULT 1,  -- Number of events to trigger action
    threshold_window_seconds INTEGER DEFAULT 60,  -- Time window in seconds
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);


-- Trigger to notify on signature changes
CREATE OR REPLACE FUNCTION notify_signatures()
RETURNS trigger AS $$
BEGIN
    PERFORM pg_notify('signature_update', 'UPDATE');
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER signature_notify
AFTER INSERT OR UPDATE OR DELETE ON signatures
FOR EACH ROW EXECUTE FUNCTION notify_signatures();

-- Dropped packets log for UI graph/table
CREATE TABLE IF NOT EXISTS dropped_packets (
    id BIGSERIAL PRIMARY KEY,
    dropped_at TIMESTAMPTZ DEFAULT NOW(),
    src_ip INET NOT NULL
);

CREATE INDEX IF NOT EXISTS dropped_packets_dropped_at_idx
    ON dropped_packets (dropped_at);

CREATE TABLE IF NOT EXISTS profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    email TEXT NOT NULL
);