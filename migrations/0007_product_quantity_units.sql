-- The existing weight_grams column stores the quantity in whole base units.
-- For legacy rows with a NULL unit, the base unit is grams.
ALTER TABLE products ADD COLUMN quantity_unit TEXT
    CHECK (quantity_unit IN ('g', 'kg', 'ml', 'L', 'un'));
