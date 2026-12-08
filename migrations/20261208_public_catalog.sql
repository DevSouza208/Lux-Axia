ALTER TABLE companies ADD COLUMN catalog_public INTEGER NOT NULL DEFAULT 0 CHECK (catalog_public IN (0, 1));
