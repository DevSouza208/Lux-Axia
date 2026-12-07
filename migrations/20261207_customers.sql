CREATE TABLE IF NOT EXISTS customers (
  company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  first_name TEXT NOT NULL,
  last_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  PRIMARY KEY (company_id, id)
);
ALTER TABLE cash_movements ADD COLUMN customer_id TEXT;
CREATE INDEX IF NOT EXISTS cash_movements_customer ON cash_movements(company_id, customer_id, created_at DESC);
