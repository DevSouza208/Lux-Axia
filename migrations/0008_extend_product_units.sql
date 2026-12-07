CREATE TABLE products_with_units (
    id TEXT PRIMARY KEY NOT NULL,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 100),
    price_cents INTEGER NOT NULL CHECK (price_cents BETWEEN 0 AND 999999999),
    weight_grams INTEGER NOT NULL CHECK (weight_grams BETWEEN 1 AND 999999999),
    photo_key TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    category TEXT NOT NULL DEFAULT '' CHECK (length(category) <= 60),
    quantity_unit TEXT CHECK (quantity_unit IN ('g', 'kg', 'ml', 'L', 'un', 'par', 'duzia', 'pacote', 'caixa', 'cm', 'm', 'm2'))
);
INSERT INTO products_with_units (id, company_id, name, price_cents, weight_grams, photo_key, created_at, category, quantity_unit)
SELECT id, company_id, name, price_cents, weight_grams, photo_key, created_at, category, quantity_unit FROM products;
DROP TABLE products;
ALTER TABLE products_with_units RENAME TO products;
CREATE INDEX products_company_name ON products(company_id, name COLLATE NOCASE, id);
