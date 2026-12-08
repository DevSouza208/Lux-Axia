ALTER TABLE cash_movements ADD COLUMN sale_id TEXT;
ALTER TABLE cash_movements ADD COLUMN voided_at TEXT;
ALTER TABLE recipe_sale_prices ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0;
ALTER TABLE combos ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0;

CREATE INDEX cash_movements_sale_receipts ON cash_movements(company_id, sale_id);

CREATE TRIGGER review_prices_after_ingredient_update
AFTER UPDATE OF price_cents, weight_grams, quantity_unit ON products
WHEN OLD.price_cents IS NOT NEW.price_cents OR OLD.weight_grams IS NOT NEW.weight_grams OR OLD.quantity_unit IS NOT NEW.quantity_unit
BEGIN
  UPDATE recipe_sale_prices SET needs_review = 1
  WHERE recipe_id IN (SELECT recipe_id FROM recipe_ingredients WHERE ingredient_id = NEW.id);
  UPDATE combos SET needs_review = 1
  WHERE id IN (SELECT combo_id FROM combo_items JOIN recipe_ingredients USING (recipe_id) WHERE ingredient_id = NEW.id);
END;

CREATE TRIGGER review_prices_after_recipe_update
AFTER UPDATE OF yield_units, labor_cents ON recipes
BEGIN
  UPDATE recipe_sale_prices SET needs_review = 1 WHERE recipe_id = NEW.id;
  UPDATE combos SET needs_review = 1 WHERE id IN (SELECT combo_id FROM combo_items WHERE recipe_id = NEW.id);
END;

CREATE TRIGGER review_prices_after_rate_update
AFTER UPDATE OF rate_bps ON platform_rates
WHEN OLD.rate_bps IS NOT NEW.rate_bps
BEGIN
  UPDATE recipe_sale_prices SET needs_review = 1 WHERE recipe_id IN (SELECT id FROM recipes WHERE company_id = NEW.company_id);
  UPDATE combos SET needs_review = 1 WHERE company_id = NEW.company_id;
END;

CREATE TRIGGER review_prices_after_rate_insert
AFTER INSERT ON platform_rates
BEGIN
  UPDATE recipe_sale_prices SET needs_review = 1 WHERE recipe_id IN (SELECT id FROM recipes WHERE company_id = NEW.company_id);
  UPDATE combos SET needs_review = 1 WHERE company_id = NEW.company_id;
END;
