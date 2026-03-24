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
    use_dynamic_threshold BOOLEAN DEFAULT false,
    action VARCHAR(20) DEFAULT 'ALERT' CHECK (action IN ('ALERT', 'BLOCK', 'DROP', 'LOG')),
    threshold_count INTEGER DEFAULT 1,  -- Number of events to trigger action
    threshold_window_seconds INTEGER DEFAULT 60,  -- Time window in seconds
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

ALTER TABLE signatures
ADD COLUMN IF NOT EXISTS use_dynamic_threshold BOOLEAN DEFAULT false;

INSERT INTO signatures (id, name, protocol, is_enabled, use_dynamic_threshold, action, threshold_count, threshold_window_seconds)
VALUES
    (1, 'ARP Spoofing', 'ARP', true, false, 'BLOCK', 3, 60),
    (2, 'Evil Twin', NULL, true, false, 'ALERT', 1, 60),
    (3, 'IP Spoofing', NULL, true, false, 'ALERT', 5, 60),
    (4, 'DNS Hijacking', 'UDP', true, false, 'ALERT', 3, 60),
    (5, 'DHCP Spoofing', 'UDP', true, false, 'ALERT', 2, 60),
    (6, 'SYN Flood DoS', 'TCP', true, false, 'BLOCK', 100, 10),
    (7, 'Traffic Spike Rate', NULL, true, true, 'ALERT', 2000, 60)
ON CONFLICT (id) DO NOTHING;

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
    bucket_start TIMESTAMPTZ NOT NULL,
    source_key TEXT NOT NULL,
    src_ip INET,
    src_mac MACADDR,
    drop_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (src_ip IS NOT NULL OR src_mac IS NOT NULL),
    UNIQUE (bucket_start, source_key)
);

CREATE INDEX IF NOT EXISTS dropped_packets_bucket_start_idx
    ON dropped_packets (bucket_start DESC);

CREATE INDEX IF NOT EXISTS dropped_packets_src_ip_idx
    ON dropped_packets (src_ip);

CREATE INDEX IF NOT EXISTS dropped_packets_src_mac_idx
    ON dropped_packets (src_mac);

CREATE TABLE IF NOT EXISTS packet_stats (
    id BIGSERIAL PRIMARY KEY,
    bucket_start TIMESTAMPTZ NOT NULL,
    source_key TEXT NOT NULL,
    src_ip INET NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (bucket_start, source_key)
);

CREATE INDEX IF NOT EXISTS packet_stats_bucket_start_idx
    ON packet_stats (bucket_start DESC);

CREATE INDEX IF NOT EXISTS packet_stats_src_ip_idx
    ON packet_stats (src_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signature_id INTEGER REFERENCES signatures(id) ON DELETE SET NULL,
    alert_type VARCHAR(50) NOT NULL,
    message TEXT NOT NULL,
    src_ip INET,
    src_mac MACADDR,
    bucket_start TIMESTAMPTZ,
    packet_count INTEGER
);

CREATE INDEX IF NOT EXISTS alerts_created_at_idx
    ON alerts (created_at DESC);

CREATE INDEX IF NOT EXISTS alerts_signature_id_idx
    ON alerts (signature_id);

CREATE TABLE IF NOT EXISTS logs (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    action_type VARCHAR(50) NOT NULL,
    message TEXT NOT NULL,
    src_ip INET,
    src_mac MACADDR,
    blacklist_type VARCHAR(10) CHECK (blacklist_type IN ('ip', 'mac', 'port')),
    blacklist_value TEXT,
    dropped_packet_bucket_id BIGINT REFERENCES dropped_packets(id) ON DELETE SET NULL,
    alert_id BIGINT REFERENCES alerts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS logs_created_at_idx
    ON logs (created_at DESC);

CREATE INDEX IF NOT EXISTS logs_alert_id_idx
    ON logs (alert_id);

CREATE TABLE IF NOT EXISTS profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    email TEXT NOT NULL
);
