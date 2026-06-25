CREATE TABLE IF NOT EXISTS stations (
    id BIGSERIAL PRIMARY KEY,
    code VARCHAR(32) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL
);


CREATE TABLE IF NOT EXISTS edges (
    id BIGSERIAL PRIMARY KEY,
    from_id BIGINT NOT NULL REFERENCES stations(id),
    to_id BIGINT NOT NULL REFERENCES stations(id),
    distance_km DOUBLE PRECISION NOT NULL CHECK (distance_km > 0),
    cost_rub DOUBLE PRECISION NOT NULL CHECK (cost_rub   >= 0),
    time_hours DOUBLE PRECISION NOT NULL CHECK (time_hours  > 0),
    max_hazard INT  NOT NULL DEFAULT 0 CHECK (max_hazard BETWEEN 0 AND 3),
    CHECK (from_id <> to_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_id);


CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    login VARCHAR(32) NOT NULL UNIQUE,
    role VARCHAR(16) NOT NULL CHECK (role IN ('admin','operator','client')),
    salt_hex VARCHAR(64) NOT NULL,
    hash_hex VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);


CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    login VARCHAR(32) NOT NULL,
    action VARCHAR(32) NOT NULL,
    details VARCHAR(256) NOT NULL DEFAULT '',
    ts TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);


CREATE TABLE IF NOT EXISTS settings (
    key   VARCHAR(64) PRIMARY KEY,
    value VARCHAR(256) NOT NULL
);
INSERT INTO settings(key, value) VALUES
    ('company_salt', '76c26e36a5f811b9d7ac59c5ef64bd2b'),
    ('company_hash', '9ad19bf8be96652fd0f05fc81b0a3f9ca6461eb342b334ca15cc5f9894a0060a')
ON CONFLICT (key) DO NOTHING;


DO $$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app') THEN
      CREATE ROLE app LOGIN PASSWORD 'app_pass_123';
   END IF;
END$$;

GRANT SELECT, INSERT, UPDATE, DELETE ON stations, edges, users TO app;
GRANT SELECT, INSERT ON audit_log TO app;
GRANT SELECT, INSERT, UPDATE ON settings TO app;
GRANT USAGE, SELECT   ON ALL SEQUENCES IN SCHEMA public TO app;


INSERT INTO users(login, role, salt_hex, hash_hex) VALUES
    ('operator', 'operator', '5ae5d06264f263c8cd888c5754ebce53', 'd58c3d832b311d3ea7b4a99c4fd602e2cb60c36eda7d6f7b8352f6328d474e6b'),
    ('admin', 'admin', 'f71808dbdb25f9e3d55e135080989eda', '14891a4526de4a32fc1a6f931b2bce5fa530c585b723379092f66d12396040ab'),
    ('client', 'client', '83afbe76d04fda38ddbeac2afad82046', 'd2a3263fd1b2951a4f8112daa1877524cf668b9f1acbdfc4a0546b81e9143c5d')
ON CONFLICT (login) DO NOTHING;


INSERT INTO stations(code, name) VALUES
    ('MSK', 'Москва'),
    ('NN',  'Нижний Новгород'),
    ('KZN', 'Казань'),
    ('EKB', 'Екатеринбург'),
    ('SAM', 'Самара')
ON CONFLICT (code) DO NOTHING;


INSERT INTO edges(from_id, to_id, distance_km, cost_rub, time_hours, max_hazard)
SELECT a.id, b.id, d, c, t, h
FROM (VALUES
    ('MSK','NN', 400.0, 18000.0,  6.0, 3),
    ('NN','MSK', 400.0, 18000.0,  6.0, 3),
    ('NN','KZN', 380.0, 16000.0,  5.5, 2),
    ('KZN','NN', 380.0, 16000.0,  5.5, 2),
    ('KZN','EKB',730.0, 31000.0, 11.0, 1),
    ('EKB','KZN',730.0, 31000.0, 11.0, 1),
    ('MSK','SAM',1050.0,42000.0, 15.0, 3),
    ('SAM','MSK',1050.0,42000.0, 15.0, 3),
    ('SAM','EKB',870.0, 35000.0, 13.0, 0),
    ('EKB','SAM',870.0, 35000.0, 13.0, 0)
) AS v(from_code, to_code, d, c, t, h)
JOIN stations a ON a.code = v.from_code
JOIN stations b ON b.code = v.to_code
ON CONFLICT DO NOTHING;
