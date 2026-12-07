ALTER TABLE products ADD COLUMN description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000);
