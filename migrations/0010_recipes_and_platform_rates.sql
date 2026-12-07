CREATE TABLE IF NOT EXISTS recipes (
    id TEXT PRIMARY KEY NOT NULL,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 100),
    yield_units INTEGER NOT NULL CHECK (yield_units BETWEEN 1 AND 1000000),
    labor_cents INTEGER NOT NULL CHECK (labor_cents BETWEEN 0 AND 999999999)
);
CREATE INDEX IF NOT EXISTS recipes_company_name ON recipes(company_id, name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS recipe_ingredients (
    recipe_id TEXT NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    ingredient_id TEXT NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    quantity_milli INTEGER NOT NULL CHECK (quantity_milli BETWEEN 1 AND 999999999),
    unit TEXT NOT NULL,
    PRIMARY KEY (recipe_id, position)
);

CREATE TABLE IF NOT EXISTS platform_rates (
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    platform TEXT NOT NULL CHECK (platform IN ('store', 'ifood', '99food', 'keeta')),
    rate_bps INTEGER NOT NULL CHECK (rate_bps BETWEEN 0 AND 9999),
    PRIMARY KEY (company_id, platform)
);
