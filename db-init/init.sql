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
