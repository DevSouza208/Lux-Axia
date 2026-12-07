CREATE TABLE IF NOT EXISTS recipe_sale_prices (
    recipe_id TEXT PRIMARY KEY NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
    prices TEXT NOT NULL CHECK (json_valid(prices))
);

CREATE TABLE IF NOT EXISTS combos (
    id TEXT PRIMARY KEY NOT NULL,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 100),
    profit_cents INTEGER NOT NULL CHECK (profit_cents BETWEEN 0 AND 999999999),
    prices TEXT NOT NULL CHECK (json_valid(prices))
);
CREATE INDEX IF NOT EXISTS combos_company_name ON combos(company_id, name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS combo_items (
    combo_id TEXT NOT NULL REFERENCES combos(id) ON DELETE CASCADE,
    recipe_id TEXT NOT NULL REFERENCES recipes(id) ON DELETE RESTRICT,
    units INTEGER NOT NULL CHECK (units BETWEEN 1 AND 1000),
    PRIMARY KEY (combo_id, recipe_id)
);
