CREATE TABLE IF NOT EXISTS schema_version (
    id INT PRIMARY KEY CHECK (id = 1),
    version TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO schema_version (id, version)
VALUES (1, 'v1')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS items (
    id SERIAL PRIMARY KEY,
    sku TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    amount_cents INT NOT NULL CHECK (amount_cents >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO items (sku, title, amount_cents)
SELECT
    'SKU-' || lpad(gs::text, 6, '0'),
    'Demo Item ' || gs::text,
    (gs * 17) % 50000
FROM generate_series(1, 10000) AS gs
ON CONFLICT (sku) DO NOTHING;
