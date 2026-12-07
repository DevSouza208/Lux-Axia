CREATE TABLE IF NOT EXISTS cash_movements (
  company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('entry','exit','sale')),
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
  description TEXT NOT NULL,
  payment_method TEXT,
  platform TEXT,
  items TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  paid_at TEXT,
  PRIMARY KEY (company_id, id)
);
CREATE INDEX IF NOT EXISTS cash_movements_company_date ON cash_movements(company_id, created_at DESC, id DESC);
