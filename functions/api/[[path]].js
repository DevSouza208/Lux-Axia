import { scryptSync } from 'node:crypto';

const sessionCookie = '__Host-axia_session';
const sessionSeconds = 7 * 24 * 60 * 60;
const scryptOptions = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
const maxImage = 3 * 1024 * 1024;
const encoder = new TextEncoder();
const industries = ['food', 'clothing', 'retail', 'services', 'other'];

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}

function problem(message, status = 400) {
  return json({ error: message }, status);
}

function hex(bytes) {
  return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
}

async function digest(value) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))));
}

function derive(password, salt) {
  return scryptSync(password, salt, 32, scryptOptions).toString('hex');
}

function sessionHeader(token, maxAge) {
  return sessionCookie + '=' + token + '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + maxAge;
}

async function authLimit(db, scope) {
  const now = Math.floor(Date.now() / 1000);
  const row = await db.prepare(`
    INSERT INTO auth_limits (scope, attempts, expires_at) VALUES (?, 1, ?)
    ON CONFLICT(scope) DO UPDATE SET
      attempts = CASE WHEN expires_at <= ? THEN 1 ELSE attempts + 1 END,
      expires_at = CASE WHEN expires_at <= ? THEN excluded.expires_at ELSE expires_at END
    RETURNING attempts
  `).bind(scope, now + 600, now, now).first();
  return row.attempts <= 12;
}

async function bodyOf(request) {
  if (!request.headers.get('Content-Type')?.startsWith('application/json')) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > 8192) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  try {
    const result = JSON.parse(await new Blob(chunks).text());
    return result && typeof result === 'object' && !Array.isArray(result) ? result : null;
  } catch {
    return null;
  }
}

async function authenticate(request, db, register) {
  const body = await bodyOf(request);
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = body?.password;
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return problem('Informe um e-mail válido e uma senha de 8 a 128 caracteres.');
  }
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  const scopes = await Promise.all([digest('ip:' + ip), digest('email:' + email)]);
  for (const scope of scopes) {
    if (!await authLimit(db, scope)) return problem('Muitas tentativas. Aguarde alguns minutos.', 429);
  }
  let user = await db.prepare('SELECT id, password_hash FROM users WHERE email = ?').bind(email).first();
  if (register && user) return problem('Já existe uma conta com esse e-mail.', 409);
  const stored = user?.password_hash?.match(/^scrypt\$32768-8-3\$([0-9a-f]{32})\$([0-9a-f]{64})$/);
  const salt = register ? crypto.getRandomValues(new Uint8Array(16)) :
    stored ? Uint8Array.from(stored[1].match(/../g), part => Number.parseInt(part, 16)) : new Uint8Array(16);
  const computed = derive(password, salt);
  if (register) {
    user = { id: crypto.randomUUID() };
    const result = await db.prepare('INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING')
      .bind(user.id, email, 'scrypt$32768-8-3$' + hex(salt) + '$' + computed).run();
    if (!result.meta.changes) return problem('Já existe uma conta com esse e-mail.', 409);
  } else {
    const expected = stored?.[2] || '0'.repeat(64);
    let difference = 0;
    for (let i = 0; i < expected.length; i++) difference |= expected.charCodeAt(i) ^ computed.charCodeAt(i);
    if (!stored || difference) return problem('E-mail ou senha incorretos.', 401);
  }
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const now = Math.floor(Date.now() / 1000);
  await db.batch([
    db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(await digest(token), user.id, now + sessionSeconds),
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now),
    db.prepare('DELETE FROM auth_limits WHERE expires_at <= ?').bind(now)
  ]);
  return json({ ok: true }, register ? 201 : 200, { 'Set-Cookie': sessionHeader(token, sessionSeconds) });
}

function validCompanyPalette(palette) {
  return palette && ['primary', 'dark', 'light'].every(key =>
    typeof palette[key] === 'string' && /^#[0-9a-f]{6}$/i.test(palette[key]));
}

function encodeCompanyPalette(palette) {
  return JSON.stringify({ primary: palette.primary, dark: palette.dark, light: palette.light });
}

function companyView(company) {
  if (!company) return null;
  const { id, name, industry, logo_key, banner_key } = company;
  return { ...(id ? { id } : {}), name, industry, catalogPublic: Boolean(company.catalog_public), palette: company.palette ? JSON.parse(company.palette) : null, logo: Boolean(logo_key), banner: Boolean(banner_key) };
}

function imageType(bytes) {
  if (bytes.length < 16) return null;
  if ([137,80,78,71,13,10,26,10].every((value, index) => bytes[index] === value)) return 'image/png';
  if (bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255) return 'image/jpeg';
  const marker = (offset, value) => [...value].every((char, i) => bytes[offset + i] === char.charCodeAt(0));
  if (marker(0, 'RIFF') && marker(8, 'WEBP')) return 'image/webp';
  return null;
}

async function uploadImage(request, env, userId, kind, company = null) {
  if (company && request.headers.get('X-Axia-Company') !== company.id) {
    return problem('A empresa ativa mudou. Abra as configurações de novo.', 409);
  }
  const reader = request.body?.getReader();
  if (!reader) return problem('Escolha uma imagem.');
  const chunks = [];
  let length = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maxImage) {
      await reader.cancel();
      return problem('A imagem pode ter até 3 MB.', 413);
    }
    chunks.push(value);
  }
  const blob = new Blob(chunks);
  const bytes = new Uint8Array(await blob.slice(0, 16).arrayBuffer());
  const contentType = imageType(bytes);
  if (!contentType) return problem('Use uma imagem JPG, PNG ou WebP.');
  const db = env.DB;
  const column = kind === 'logo' ? 'logo_key' : 'banner_key';
  const old = company ? { image: company[column] } :
    await db.prepare('SELECT ' + column + ' AS image FROM company_drafts WHERE user_id = ?').bind(userId).first();
  const key = 'companies/' + (company?.id || userId) + '/' + kind + '/' + crypto.randomUUID();
  await env.COMPANY_ASSETS.put(key, blob, { httpMetadata: { contentType } });
  let result;
  try {
    result = company
      ? await db.prepare(`UPDATE companies SET ${column} = ? WHERE id = ? AND owner_id = ? AND ${column} IS ?`)
        .bind(key, company.id, userId, old.image).run()
      : await db.prepare(`
      INSERT INTO company_drafts (user_id, ${column})
      SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM companies WHERE id = ?)
      ON CONFLICT(user_id) DO UPDATE SET ${column} = excluded.${column}
    `).bind(userId, key, userId).run();
  } catch (error) {
    await env.COMPANY_ASSETS.delete(key);
    throw error;
  }
  if (!result.meta.changes) {
    await env.COMPANY_ASSETS.delete(key);
    return problem(company ? 'A imagem mudou. Abra as configurações e tente novamente.' : 'A primeira empresa já foi criada.', 409);
  }
  if (old?.image) await env.COMPANY_ASSETS.delete(old.image).catch(() => {});
  return json(company ? { company: companyView({ ...company, [column]: key }) } : { ok: true });
}


const productUnits = new Set(['g', 'kg', 'ml', 'L', 'un', 'par', 'duzia', 'pacote', 'caixa', 'cm', 'm', 'm2']);

function productView(row) {
  const unit = row.quantity_unit ?? (row.weight_grams >= 1000 ? 'kg' : 'g');
  const quantityBase = row.weight_grams;
  return {
    id: row.id, name: row.name, priceCents: row.price_cents,
    quantityBase, unit, category: row.category, description: row.description, photo: Boolean(row.photo_key),
    ...(['g', 'kg'].includes(unit) ? { weightGrams: quantityBase } : {})
  };
}

async function readProductPhoto(request) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let length = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maxImage) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const file = new Blob(chunks);
  const type = imageType(new Uint8Array(await file.slice(0, 16).arrayBuffer()));
  return type ? { file, type } : null;
}

async function handleServices(request, env, route, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const db = env.DB;
  const view = r => ({id:r.id,name:r.name,description:r.description,priceCents:r.price_cents,active:Boolean(r.active),photo:Boolean(r.photo_key)});
  if (route !== 'services') {
    const match = route.match(/^services\/([0-9a-f-]{36})\/photo$/);
    return match ? handleCatalogPhoto(request, env, company, 'services', match[1]) : problem('Página não encontrada.',404);
  }
  if (request.method === 'GET') {
    const rows = await db.prepare('SELECT * FROM services WHERE company_id = ? ORDER BY name COLLATE NOCASE').bind(company.id).all();
    return json({companyId:company.id,services:rows.results.map(view)});
  }
  if (request.method !== 'POST') return problem('Método inválido.',405);
  const d = await bodyOf(request);
  if (d?.companyId !== company.id) return problem('A empresa ativa mudou.',409);
  const name = typeof d.name === 'string' ? d.name.trim() : '';
  const description = typeof d.description === 'string' ? d.description.trim() : '';
  if (!name || name.length > 100 || description.length > 1000 || !Number.isSafeInteger(d.priceCents) || d.priceCents < 0 || d.priceCents > 999999999 || typeof d.active !== 'boolean') return problem('Confira os dados do serviço.');
  const row = d.id ? await db.prepare('UPDATE services SET name=?,description=?,price_cents=?,active=? WHERE id=? AND company_id=? RETURNING *').bind(name,description,d.priceCents,+d.active,d.id,company.id).first() : await db.prepare('INSERT INTO services (id,company_id,name,description,price_cents,active) VALUES (?,?,?,?,?,?) RETURNING *').bind(crypto.randomUUID(),company.id,name,description,d.priceCents,+d.active).first();
  return row ? json({service:view(row)}) : problem('Serviço não encontrado.',404);
}

async function handleProducts({ request, env }, route, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const method = request.method;
  const db = env.DB;
  if (route === 'products') {
    if (method === 'GET') {
      const rows = await db.prepare('SELECT * FROM products WHERE company_id = ? ORDER BY name COLLATE NOCASE, id')
        .bind(company.id).all();
      return json({ companyId: company.id, products: rows.results.map(productView) });
    }
    const data = await bodyOf(request);
    if (data?.companyId !== company.id) return problem('A empresa ativa mudou. Abra Produtos de novo.', 409);
    const name = typeof data.name === 'string' ? data.name.trim() : '';
    const { id, priceCents } = data;
    const unit = data.unit === undefined ? 'g' : data.unit;
    const quantityBase = data.quantityBase ?? data.weightGrams;
    const category = typeof data.category === 'string' ? data.category.trim().replace(/\s+/gu, ' ').normalize('NFC') : null;
    const description = typeof data.description === 'string' ? data.description.trim() : null;
    if (data.description !== undefined && (description === null || description.length > 1000)) {
      return problem('Use uma descrição com até 1.000 caracteres.');
    }
    if (data.category !== undefined && (category === null || category.length > 60)) return problem('Use uma categoria com até 60 caracteres.');
    if (!name || name.length > 100 || !Number.isSafeInteger(priceCents) || priceCents < 0 || priceCents > 999999999 ||
        !productUnits.has(unit) || !Number.isSafeInteger(quantityBase) || quantityBase < 1 || quantityBase > 999999999) {
      return problem('Informe um nome, um preço e uma quantidade válidos.');
    }
    if (id !== undefined && (typeof id !== 'string' || id.length > 64)) return problem('Produto inválido.');
    if (id !== undefined) {
      const result = await db.prepare(`UPDATE products SET name = ?, price_cents = ?, weight_grams = ?, quantity_unit = ?, category = coalesce(?, category), description = coalesce(?, description) WHERE id = ? AND company_id = ? AND (? OR quantity_unit IS NULL OR quantity_unit IN ('g', 'kg')) RETURNING *`)
        .bind(name, priceCents, quantityBase, unit, category, description, id, company.id, data.unit !== undefined ? 1 : 0).first();
      return result ? json({ product: productView(result) }) : problem('Produto não encontrado.', 404);
    }
    const result = await db.prepare('INSERT INTO products (id, company_id, name, price_cents, weight_grams, quantity_unit, category, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .bind(crypto.randomUUID(), company.id, name, priceCents, quantityBase, unit, category ?? '', description ?? '').first();
    return json({ product: productView(result) }, 201);
  }

  const match = route.match(/^products\/([0-9a-f-]{36})\/photo$/);
  if (!match) return problem('Página não encontrada.', 404);
  return handleCatalogPhoto(request, env, company, 'products', match[1]);
}

async function handleCatalogPhoto(request, env, company, kind, id) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const db = env.DB;
  const method = request.method;
  const product = await db.prepare('SELECT * FROM ' + kind + ' WHERE id = ? AND company_id = ?').bind(id, company.id).first();
  if (!product) return problem('Produto não encontrado.', 404);
  if (method === 'GET') {
    const object = product.photo_key && await env.COMPANY_ASSETS.get(product.photo_key);
    if (!object) return problem('Imagem não encontrada.', 404);
    return new Response(object.body, { headers: {
      'Content-Type': object.httpMetadata.contentType, 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff'
    } });
  }
  if (request.headers.get('X-Axia-Company') !== company.id) return problem('A empresa ativa mudou. Abra Produtos de novo.', 409);
  const photo = await readProductPhoto(request);
  if (!photo) return problem('Use uma imagem JPG, PNG ou WebP de até 3 MB.');
  const key = kind + '/' + company.id + '/' + id + '/' + crypto.randomUUID();
  await env.COMPANY_ASSETS.put(key, photo.file, { httpMetadata: { contentType: photo.type } });
  let updated;
  try {
    updated = await db.prepare('UPDATE ' + kind + ' SET photo_key = ? WHERE id = ? AND company_id = ? AND photo_key IS ? RETURNING *')
      .bind(key, id, company.id, product.photo_key).first();
  } catch (error) {
    await env.COMPANY_ASSETS.delete(key).catch(() => {});
    throw error;
  }
  if (!updated) {
    await env.COMPANY_ASSETS.delete(key).catch(() => {});
    return problem('A foto mudou durante o envio. Tente novamente.', 409);
  }
  if (product.photo_key) await env.COMPANY_ASSETS.delete(product.photo_key).catch(() => {});
  return json(kind === 'products' ? { product: productView(updated) } : { ok: true });
}

const recipeUnitTypes = {
  g: 'mass', kg: 'mass', ml: 'volume', L: 'volume', un: 'count', par: 'count',
  duzia: 'count', pacote: 'pack', caixa: 'box', cm: 'length', m: 'length', m2: 'area'
};
const defaultPlatformRates = { store: 0, ifood: 3400, '99food': 4400, keeta: 4400 };

function recipeView(row, ingredients = []) {
  return { id: row.id, name: row.name, yieldUnits: row.yield_units, laborCents: row.labor_cents, ingredients, photo: Boolean(row.photo_key) };
}

async function handleRecipes(request, db, route, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const companyId = company.id;
  if (request.method === 'GET' && route === 'recipes') {
    const [recipes, ingredients, catalog, rates] = await db.batch([
      db.prepare('SELECT * FROM recipes WHERE company_id = ? ORDER BY name COLLATE NOCASE, id').bind(companyId),
      db.prepare(`
        SELECT i.recipe_id, i.ingredient_id, i.quantity_milli, i.unit
        FROM recipe_ingredients i JOIN recipes r ON r.id = i.recipe_id
        WHERE r.company_id = ? ORDER BY i.recipe_id, i.position
      `).bind(companyId),
      db.prepare('SELECT * FROM products WHERE company_id = ? ORDER BY name COLLATE NOCASE, id').bind(companyId),
      db.prepare('SELECT platform, rate_bps FROM platform_rates WHERE company_id = ?').bind(companyId)
    ]);
    const lines = new Map();
    for (const row of ingredients.results) {
      if (!lines.has(row.recipe_id)) lines.set(row.recipe_id, []);
      lines.get(row.recipe_id).push({ ingredientId: row.ingredient_id, quantityMilli: row.quantity_milli, unit: row.unit });
    }
    return json({
      companyId,
      services: services.results.map(row => ({id:row.id,name:row.name,photo:Boolean(row.photo_key),prices:Object.fromEntries(Object.keys(defaultPlatformRates).map(key=>[key,row.price_cents]))})),
      recipes: recipes.results.map(row => recipeView(row, lines.get(row.id))),
      catalog: catalog.results.map(productView),
      rates: { ...defaultPlatformRates, ...Object.fromEntries(rates.results.map(row => [row.platform, row.rate_bps])) }
    });
  }
  if (request.method !== 'POST') return problem('Método inválido.', 405);
  const data = await bodyOf(request);
  if (data?.companyId !== companyId) return problem('A empresa ativa mudou. Abra a seção de novo.', 409);
  if (route === 'platform-rates') {
    const platforms = Object.keys(defaultPlatformRates);
    if (!platforms.every(key => Number.isSafeInteger(data.rates?.[key]) && data.rates[key] >= 0 && data.rates[key] <= 9999)) {
      return problem('Informe taxas de 0% a 99,99%.');
    }
    await db.batch(platforms.map(key => db.prepare(`
      INSERT INTO platform_rates (company_id, platform, rate_bps) VALUES (?, ?, ?)
      ON CONFLICT(company_id, platform) DO UPDATE SET rate_bps = excluded.rate_bps
    `).bind(companyId, key, data.rates[key])));
    return json({ ok: true });
  }
  const name = typeof data.name === 'string' ? data.name.trim() : '';
  const { id, yieldUnits, laborCents, ingredients } = data;
  if (!name || name.length > 100 || !Number.isSafeInteger(yieldUnits) || yieldUnits < 1 || yieldUnits > 1000000 ||
      !Number.isSafeInteger(laborCents) || laborCents < 0 || laborCents > 999999999 ||
      !Array.isArray(ingredients) || ingredients.length < 1 || ingredients.length > 50) {
    return problem('Preencha o nome, o rendimento, a mão de obra e pelo menos um insumo.');
  }
  if (id !== undefined && (typeof id !== 'string' || id.length > 64)) return problem('Produto inválido.');
  if (id !== undefined && !await db.prepare('SELECT id FROM recipes WHERE id = ? AND company_id = ?').bind(id, companyId).first()) {
    return problem('Produto não encontrado.', 404);
  }
  const insumos = await db.prepare('SELECT id, quantity_unit FROM products WHERE company_id = ?').bind(companyId).all();
  const units = new Map(insumos.results.map(row => [row.id, recipeUnitTypes[row.quantity_unit ?? 'g']]));
  if (!ingredients.every(item => item && units.has(item.ingredientId) &&
    Number.isSafeInteger(item.quantityMilli) && item.quantityMilli > 0 && item.quantityMilli <= 999999999 &&
    Object.hasOwn(recipeUnitTypes, item.unit) && recipeUnitTypes[item.unit] === units.get(item.ingredientId))) {
    return problem('Escolha insumos da empresa e use quantidades e unidades compatíveis.');
  }
  const recipeId = id ?? crypto.randomUUID();
  const statements = id === undefined
    ? [db.prepare('INSERT INTO recipes (id, company_id, name, yield_units, labor_cents) VALUES (?, ?, ?, ?, ?)').bind(recipeId, companyId, name, yieldUnits, laborCents)]
    : [
      db.prepare('UPDATE recipes SET name = ?, yield_units = ?, labor_cents = ? WHERE id = ? AND company_id = ?').bind(name, yieldUnits, laborCents, recipeId, companyId),
      db.prepare('DELETE FROM recipe_ingredients WHERE recipe_id = ?').bind(recipeId)
    ];
  await db.batch([...statements, ...ingredients.map((line, position) => db.prepare(
    'INSERT INTO recipe_ingredients (recipe_id, position, ingredient_id, quantity_milli, unit) VALUES (?, ?, ?, ?, ?)'
  ).bind(recipeId, position, line.ingredientId, line.quantityMilli, line.unit))]);
  return json({ recipe: { id: recipeId, name, yieldUnits, laborCents, ingredients } }, id === undefined ? 201 : 200);
}

function validSalePrices(prices) {
  if (!prices || typeof prices !== 'object' || Array.isArray(prices)) return false;
  const keys = Object.keys(defaultPlatformRates);
  return Object.keys(prices).length === keys.length && keys.every(key =>
    Object.hasOwn(prices, key) && Number.isSafeInteger(prices[key]) && prices[key] >= 0 && prices[key] <= 999999999999);
}

async function handleSales(request, db, route, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const companyId = company.id;
  if (request.method === 'GET' && route === 'sales-catalog') {
    const [recipes, combos, items, services] = await db.batch([
      db.prepare(`
        SELECT r.id, r.name, r.photo_key, p.prices, p.needs_review FROM recipes r
        LEFT JOIN recipe_sale_prices p ON p.recipe_id = r.id
        WHERE r.company_id = ? ORDER BY r.name COLLATE NOCASE, r.id
      `).bind(companyId),
      db.prepare('SELECT id, name, profit_cents, prices, needs_review FROM combos WHERE company_id = ? ORDER BY name COLLATE NOCASE, id').bind(companyId),
      db.prepare(`
        SELECT i.combo_id, i.recipe_id, i.units FROM combo_items i JOIN combos c ON c.id = i.combo_id
        WHERE c.company_id = ? ORDER BY i.combo_id, i.recipe_id
      `).bind(companyId),
      db.prepare('SELECT id,name,photo_key,price_cents FROM services WHERE company_id=? AND active=1 ORDER BY name COLLATE NOCASE').bind(companyId)
    ]);
    const lines = new Map();
    for (const item of items.results) {
      if (!lines.has(item.combo_id)) lines.set(item.combo_id, []);
      lines.get(item.combo_id).push({ recipeId: item.recipe_id, units: item.units });
    }
    return json({
      companyId,
      recipes: recipes.results.map(row => ({ id: row.id, name: row.name, photo: Boolean(row.photo_key), needsReview: Boolean(row.needs_review), prices: row.prices ? JSON.parse(row.prices) : null })),
      combos: combos.results.map(row => ({
        id: row.id, name: row.name, profitCents: row.profit_cents, needsReview: Boolean(row.needs_review), prices: JSON.parse(row.prices), items: lines.get(row.id) || []
      }))
    });
  }
  if (request.method !== 'POST' || route === 'sales-catalog') return problem('Método inválido.', 405);
  const data = await bodyOf(request);
  if (data?.companyId !== companyId) return problem('A empresa ativa mudou. Abra a seção de novo.', 409);
  if (!validSalePrices(data.prices)) return problem('Os preços precisam ser válidos para as quatro formas de venda.');
  const prices = JSON.stringify(data.prices);
  if (route === 'recipe-sale-prices') {
    if (typeof data.recipeId !== 'string' || data.recipeId.length > 64) return problem('Selecione um produto.');
    const result = await db.prepare(`
      INSERT INTO recipe_sale_prices (recipe_id, prices)
      SELECT id, ? FROM recipes WHERE id = ? AND company_id = ?
      ON CONFLICT(recipe_id) DO UPDATE SET prices = excluded.prices, needs_review = 0
    `).bind(prices, data.recipeId, companyId).run();
    return result.meta.changes ? json({ ok: true }) : problem('Produto não encontrado.', 404);
  }
  const { id, profitCents, items } = data;
  const name = typeof data.name === 'string' ? data.name.trim() : '';
  if (!name || name.length > 100 || !Number.isSafeInteger(profitCents) || profitCents < 0 || profitCents > 999999999 ||
      !Array.isArray(items) || !items.length || items.length > 50 ||
      !items.every(item => item && typeof item.recipeId === 'string' && item.recipeId.length <= 64 &&
        Number.isSafeInteger(item.units) && item.units >= 1 && item.units <= 1000) ||
      new Set(items.map(item => item.recipeId)).size !== items.length) return problem('Informe o nome, o lucro e os produtos do combo.');
  if (id !== undefined && (typeof id !== 'string' || id.length > 64)) return problem('Combo inválido.');
  if (id !== undefined && !await db.prepare('SELECT id FROM combos WHERE id = ? AND company_id = ?').bind(id, companyId).first()) {
    return problem('Combo não encontrado.', 404);
  }
  const recipes = await db.prepare('SELECT id FROM recipes WHERE company_id = ?').bind(companyId).all();
  const allowed = new Set(recipes.results.map(row => row.id));
  if (!items.every(item => allowed.has(item.recipeId))) return problem('Escolha produtos da empresa ativa.');
  const comboId = id ?? crypto.randomUUID();
  const mutations = id === undefined
    ? [db.prepare('INSERT INTO combos (id, company_id, name, profit_cents, prices) VALUES (?, ?, ?, ?, ?)').bind(comboId, companyId, name, profitCents, prices)]
    : [
      db.prepare('UPDATE combos SET name = ?, profit_cents = ?, prices = ?, needs_review = 0 WHERE id = ? AND company_id = ?').bind(name, profitCents, prices, comboId, companyId),
      db.prepare('DELETE FROM combo_items WHERE combo_id = ?').bind(comboId)
    ];
  await db.batch([...mutations, ...items.map(item => db.prepare(
    'INSERT INTO combo_items (combo_id, recipe_id, units) VALUES (?, ?, ?)'
  ).bind(comboId, item.recipeId, item.units))]);
  return json({ id: comboId }, id === undefined ? 201 : 200);
}


const paymentMethods = ['pix', 'cash', 'debit', 'credit', 'platform', 'other'];


const saleRemaining = (alias) => `CASE WHEN ${alias}.paid_at IS NOT NULL OR ${alias}.voided_at IS NOT NULL THEN 0 ELSE
  ${alias}.amount_cents - COALESCE((SELECT SUM(receipt.amount_cents) FROM cash_movements receipt
    WHERE receipt.company_id = ${alias}.company_id AND receipt.sale_id = ${alias}.id AND receipt.voided_at IS NULL), 0) END`;

async function handleCustomers(request, db, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const companyId = company.id;
  if (request.method === 'GET') {
    const id = new URL(request.url).searchParams.get('id');
    if (id !== null) {
      if (id !== 'legacy' && !/^[0-9a-f-]{36}$/.test(id)) return problem('Cliente inválido.');
      const customer = id === 'legacy' ? null : await db.prepare(
        'SELECT id, first_name, last_name, phone FROM customers WHERE company_id = ? AND id = ?'
      ).bind(companyId, id).first();
      if (!customer && id !== 'legacy') return problem('Cliente não encontrado.', 404);
      const filter = id === 'legacy' ? 'customer_id IS NULL' : 'customer_id = ?';
      const debts = await db.prepare(`SELECT id, description, amount_cents, created_at, paid_at, voided_at,
        CAST((${saleRemaining('m')}) AS TEXT) AS remaining
        FROM cash_movements m WHERE company_id = ? AND kind = 'sale' AND ${filter} ${id === 'legacy' ? `AND (${saleRemaining('m')}) > 0` : ''}
        ORDER BY (${saleRemaining('m')}) = 0, created_at DESC, id DESC`).bind(...(customer ? [companyId, id] : [companyId])).all();
      return json({ companyId, customer, debts: debts.results });
    }
    const [customers, legacy] = await db.batch([
      db.prepare(`SELECT c.id, c.first_name, c.last_name, c.phone,
        CAST(COALESCE(SUM(${saleRemaining('m')}), 0) AS TEXT) AS pending
        FROM customers c LEFT JOIN cash_movements m ON m.company_id = c.company_id AND m.customer_id = c.id
          AND m.kind = 'sale' AND m.paid_at IS NULL
        WHERE c.company_id = ? GROUP BY c.id ORDER BY c.first_name COLLATE NOCASE, c.last_name COLLATE NOCASE, c.id`).bind(companyId),
      db.prepare(`SELECT CAST(COALESCE(SUM(${saleRemaining('m')}), 0) AS TEXT) AS pending, COUNT(*) AS count
        FROM cash_movements m WHERE company_id = ? AND kind = 'sale' AND customer_id IS NULL AND (${saleRemaining('m')}) > 0`).bind(companyId)
    ]);
    return json({ companyId, customers: customers.results, legacy: legacy.results[0] });
  }
  const data = await bodyOf(request);
  if (data?.companyId !== companyId) return problem('A empresa ativa mudou.', 409);
  const first = typeof data.firstName === 'string' ? data.firstName.trim() : '';
  const last = typeof data.lastName === 'string' ? data.lastName.trim() : '';
  const phone = typeof data.phone === 'string' ? data.phone.trim() : '';
  const digits = phone.replace(/\D/g, '');
  if (!first || first.length > 80 || !last || last.length > 80 || phone.length > 32 ||
      !/^\+?[\d() .-]+$/.test(phone) || digits.length < 10 || digits.length > 15) {
    return problem('Informe nome, sobrenome e telefone com DDD.');
  }
  if (typeof data.id !== 'string' || !/^[0-9a-f-]{36}$/.test(data.id)) return problem('Cadastro inválido.');
  await db.prepare(`INSERT INTO customers (company_id, id, first_name, last_name, phone)
    VALUES (?, ?, ?, ?, ?) ON CONFLICT(company_id, id) DO NOTHING`).bind(companyId, data.id, first, last, phone).run();
  return json({ companyId, customer: await db.prepare(
    'SELECT id, first_name, last_name, phone FROM customers WHERE company_id = ? AND id = ?'
  ).bind(companyId, data.id).first() }, 201);
}


async function workspaceOverview(db, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const companyId = company.id;
  const [totals, recent, receivables, bestSellers] = await db.batch([
    db.prepare(`SELECT
      CAST(COALESCE(SUM(CASE WHEN kind = 'sale' AND date(created_at, '-3 hours') = date('now', '-3 hours') THEN amount_cents ELSE 0 END), 0) AS TEXT) AS sales,
      CAST(COALESCE(SUM(CASE WHEN kind = 'exit' AND date(paid_at, '-3 hours') = date('now', '-3 hours') THEN amount_cents ELSE 0 END), 0) AS TEXT) AS expenses,
      CAST(COALESCE(SUM(CASE WHEN paid_at IS NULL THEN 0 WHEN kind = 'exit' THEN -amount_cents ELSE amount_cents END), 0) AS TEXT) AS balance,
      CAST(COALESCE(SUM(CASE WHEN kind = 'sale' THEN (${saleRemaining('m')}) ELSE 0 END), 0) AS TEXT) AS pending
      FROM cash_movements m WHERE company_id = ? AND voided_at IS NULL`).bind(companyId),
    db.prepare(`SELECT kind, description, paid_at, amount_cents FROM cash_movements
      WHERE company_id = ? AND paid_at IS NOT NULL AND voided_at IS NULL ORDER BY paid_at DESC, id DESC LIMIT 5`).bind(companyId),
    db.prepare(`SELECT c.id, c.first_name, c.last_name, CAST(SUM(${saleRemaining('m')}) AS TEXT) AS pending
      FROM cash_movements m LEFT JOIN customers c ON c.company_id = m.company_id AND c.id = m.customer_id
      WHERE m.company_id = ? AND m.kind = 'sale' AND (${saleRemaining('m')}) > 0
      GROUP BY c.id, c.first_name, c.last_name ORDER BY SUM(${saleRemaining('m')}) DESC, c.id LIMIT 4`).bind(companyId),
    db.prepare(`WITH sold AS (
        SELECT json_extract(line.value, '$.key') AS item_key, json_extract(line.value, '$.name') AS name,
          json_extract(line.value, '$.units') AS units, json_extract(line.value, '$.components') AS components
        FROM cash_movements m JOIN json_each(m.items) line
        WHERE m.company_id = ? AND m.kind = 'sale' AND m.voided_at IS NULL
          AND m.created_at >= datetime(date('now', '-3 hours', '-29 days'), '+3 hours')
      ), units AS (
        SELECT substr(item_key, 8) AS recipe_id, name, units FROM sold WHERE item_key LIKE 'recipe:%'
        UNION ALL
        SELECT json_extract(part.value, '$.recipeId'), json_extract(part.value, '$.name'),
          sold.units * json_extract(part.value, '$.units')
        FROM sold JOIN json_each(sold.components) part WHERE item_key LIKE 'combo:%'
        UNION ALL
        SELECT part.recipe_id, NULL, sold.units * part.units FROM sold
        JOIN combo_items part ON part.combo_id = substr(sold.item_key, 7)
        WHERE sold.item_key LIKE 'combo:%' AND sold.components IS NULL
      )
      SELECT units.recipe_id AS id, r.photo_key IS NOT NULL AS photo,
        COALESCE(r.name, MAX(units.name), 'Produto') AS name, SUM(units.units) AS units
      FROM units LEFT JOIN recipes r ON r.company_id = ? AND r.id = units.recipe_id
      GROUP BY units.recipe_id, r.photo_key, r.name
      ORDER BY units DESC, name COLLATE NOCASE, units.recipe_id LIMIT 3`).bind(companyId, companyId)
  ]);
  return json({ companyId, totals: totals.results[0], recent: recent.results, receivables: receivables.results, bestSellers: bestSellers.results });
}

async function handleCashFlow(request, db, route, company) {
  if (!company) return problem('Crie uma empresa primeiro.', 409);
  const companyId = company.id;
  if (request.method === 'GET' && route === 'cash-flow') {
    const params = new URL(request.url).searchParams;
    const year = params.get('year') || '';
    const month = params.get('month') || '';
    const sort = params.get('sort') || 'recent';
    const page = Number(params.get('page') || '1');
    const date = 'COALESCE(paid_at, created_at)';
    const orders = {
      recent: date + ' DESC, id DESC',
      oldest: date + ' ASC, id ASC',
      highest: 'amount_cents DESC, ' + date + ' DESC, id DESC',
      lowest: 'amount_cents ASC, ' + date + ' DESC, id DESC'
    };
    if ((year && !/^20[0-9]{2}$/.test(year)) || (month && (!year || !/^(0[1-9]|1[0-2])$/.test(month))) ||
        !Object.hasOwn(orders, sort) || !Number.isSafeInteger(page) || page < 1 || page > 1000000) {
      return problem('Confira os filtros do fluxo de caixa.');
    }
    const period = year ? ' AND ' + date + " >= datetime(?, '+3 hours') AND " + date + " < datetime(?, ?, '+3 hours')" : '';
    const firstDay = year + '-' + (month || '01') + '-01';
    const scope = year ? [companyId, firstDay, firstDay, month ? '+1 month' : '+1 year'] : [companyId];
    const pageSize = 50;
    const [totals, history, years] = await db.batch([
      db.prepare(`SELECT
        CAST(COALESCE(SUM(CASE WHEN kind <> 'exit' AND paid_at IS NOT NULL THEN amount_cents ELSE 0 END), 0) AS TEXT) AS entries,
        CAST(COALESCE(SUM(CASE WHEN kind = 'exit' THEN amount_cents ELSE 0 END), 0) AS TEXT) AS exits
        FROM cash_movements WHERE company_id = ? AND paid_at IS NOT NULL AND voided_at IS NULL${period}`).bind(...scope),
      db.prepare(`SELECT id, kind, amount_cents, description, payment_method, platform, created_at, paid_at, sale_id, voided_at,
          CAST((${saleRemaining('m')}) AS TEXT) AS remaining
        FROM cash_movements m WHERE company_id = ? AND (paid_at IS NOT NULL OR kind = 'sale')${period}
        ORDER BY ${orders[sort]} LIMIT ? OFFSET ?`).bind(...scope, pageSize + 1, (page - 1) * pageSize),
      db.prepare(`SELECT DISTINCT strftime('%Y', ${date}, '-3 hours') AS year
        FROM cash_movements WHERE company_id = ? AND (paid_at IS NOT NULL OR kind = 'sale') ORDER BY year DESC`).bind(companyId)
    ]);
    return json({ companyId, totals: totals.results[0], movements: history.results.slice(0, pageSize),
      hasMore: history.results.length > pageSize, years: years.results.map(row => row.year) });
  }
  if (request.method !== 'POST') return problem('Método inválido.', 405);
  const data = await bodyOf(request);
  if (data?.companyId !== companyId) return problem('A empresa ativa mudou. Abra a seção de novo.', 409);
  if (typeof data.id !== 'string' || !/^[0-9a-f-]{36}$/.test(data.id)) return problem('Lançamento inválido.');
  if (route === 'cash-void') {
    const result = await db.prepare(`UPDATE cash_movements SET voided_at = COALESCE(voided_at, CURRENT_TIMESTAMP)
      WHERE company_id = ? AND (id = ? OR sale_id = ?)
        AND EXISTS (SELECT 1 FROM cash_movements sale WHERE sale.company_id = ? AND sale.id = ? AND sale.kind = 'sale')`)
      .bind(companyId, data.id, data.id, companyId, data.id).run();
    return result.meta.changes ? json({ ok: true }) : problem('Venda não encontrada.', 404);
  }
  if (route === 'cash-payment') {
    if (!paymentMethods.includes(data.payment) || !Number.isSafeInteger(data.amount) || data.amount < 1 ||
        typeof data.receiptId !== 'string' || !/^[0-9a-f-]{36}$/.test(data.receiptId)) return problem('Informe um valor e a forma de recebimento.');
    await db.prepare(`INSERT INTO cash_movements
      (company_id, id, kind, amount_cents, description, payment_method, customer_id, sale_id, paid_at)
      SELECT m.company_id, ?, 'entry', ?, 'Recebimento · ' || m.description, ?, m.customer_id, m.id, CURRENT_TIMESTAMP
      FROM cash_movements m WHERE m.company_id = ? AND m.id = ? AND m.kind = 'sale'
        AND m.amount_cents > 0 AND (${saleRemaining('m')}) >= ?
      ON CONFLICT(company_id, id) DO NOTHING`)
      .bind(data.receiptId, data.amount, data.payment, companyId, data.id, data.amount).run();
    const receipt = await db.prepare(`SELECT id FROM cash_movements
      WHERE company_id = ? AND id = ? AND sale_id = ? AND amount_cents = ? AND payment_method = ?`)
      .bind(companyId, data.receiptId, data.id, data.amount, data.payment).first();
    return receipt ? json({ ok: true }) : problem('O valor em aberto mudou. Confira a ficha do cliente.', 409);
  }
  const existing = await db.prepare('SELECT id FROM cash_movements WHERE company_id = ? AND id = ?').bind(companyId, data.id).first();
  if (existing) return json({ id: existing.id });

  let amount = data.amount;
  let description = typeof data.description === 'string' ? data.description.trim() : '';
  let kind = data.kind;
  let payment = null;
  let platform = null;
  let items = null;
  let paid = true;
  let customerId = null;
  if (route === 'cash-checkout') {
    kind = 'sale';
    ({ payment, platform, paid } = data);
    if (!(paymentMethods.includes(payment) || (!paid && payment === null)) || !Object.hasOwn(defaultPlatformRates, platform) || typeof paid !== 'boolean' ||
        !Array.isArray(data.items) || !data.items.length || data.items.length > 100 ||
        !data.items.every(item => item && /^(recipe|combo|service):[0-9a-f-]{36}$/.test(item.key) &&
          Number.isInteger(item.units) && item.units >= 1 && item.units <= 1000) ||
        new Set(data.items.map(item => item.key)).size !== data.items.length) return problem('Confira os itens e a forma de pagamento.');
    if (!paid) {
      if (typeof data.customerId !== 'string' || !/^[0-9a-f-]{36}$/.test(data.customerId) ||
          !await db.prepare('SELECT id FROM customers WHERE company_id = ? AND id = ?').bind(companyId, data.customerId).first()) {
        return problem('Selecione um cliente para a venda a prazo.');
      }
      customerId = data.customerId;
    }
    const catalog = await (await handleSales({ method: 'GET' }, db, 'sales-catalog', company)).json()
      .catch(() => null);
    if (!catalog?.recipes) return problem('Não foi possível consultar os preços.', 500);
    const products = new Map([
      ...catalog.recipes.map(item => ['recipe:' + item.id, item]),
      ...catalog.combos.map(item => ['combo:' + item.id, item]),
      ...catalog.services.map(item => ['service:' + item.id, item])
    ]);
    const lines = [];
    let total = 0n;
    for (const line of data.items) {
      const item = products.get(line.key);
      const price = item?.prices?.[platform];
      if (!Number.isSafeInteger(price) || price < 0) return problem('Um item ficou indisponível. Reabra o Caixa.', 409);
      if (item.needsReview && data.reviewedPrices !== true) return problem('Confirme os preços que precisam de revisão.', 409);
      const components = item.items?.map(part => ({
        ...part, name: products.get('recipe:' + part.recipeId)?.name
      }));
      lines.push({ key: line.key, units: line.units, name: item.name, unitPriceCents: price, components });
      total += BigInt(price) * BigInt(line.units);
    }
    if (total.toString() !== String(amount) || total > BigInt(Number.MAX_SAFE_INTEGER)) {
      return problem('O total mudou. Reabra o Caixa e confira os preços.', 409);
    }
    amount = Number(total);
    description = lines.map(line => line.units + '× ' + line.name).join(', ');
    items = JSON.stringify(lines);
  } else if (!['entry', 'exit'].includes(kind) || !description || description.length > 160 ||
             !Number.isSafeInteger(amount) || amount < 1 || amount > 999999999999) {
    return problem('Informe uma descrição e um valor maior que zero.');
  }
  await db.prepare(`INSERT INTO cash_movements
    (company_id, id, kind, amount_cents, description, payment_method, platform, items, customer_id, paid_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE NULL END)
    ON CONFLICT(company_id, id) DO NOTHING`
  ).bind(companyId, data.id, kind, amount, description, payment, platform, items, customerId, paid ? 1 : 0).run();
  return json({ id: data.id }, 201);
}

const publicCatalogHeaders = { 'Access-Control-Allow-Origin': '*' };
const catalogIdPattern = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const publicCatalogRoute = new RegExp('^public/v1/catalog/(' + catalogIdPattern +
  ')(?:/items/(' + catalogIdPattern + ')(/photo)?)?$');
const catalogIsPriced = `json_type(prices, '$.store') = 'integer' AND json_extract(prices, '$.store') BETWEEN 0 AND 999999999999`;

async function publicCatalog(request, env, route) {
  const fail = (message, status) => json({ error: message }, status, publicCatalogHeaders);
  const match = route.match(publicCatalogRoute);
  if (!match) return fail('Catálogo não encontrado.', 404);
  if (request.method !== 'GET') return fail('Método inválido.', 405);
  const [, companyId, itemId, photo] = match;
  const db = env.DB;
  const company = await db.prepare('SELECT id, name FROM companies WHERE id = ? AND catalog_public = 1')
    .bind(companyId).first();
  if (!company) return fail('Catálogo não encontrado.', 404);

  if (photo) {
    const item = await db.prepare(`SELECT r.photo_key FROM recipes r
      JOIN recipe_sale_prices p ON p.recipe_id = r.id
      JOIN companies c ON c.id = r.company_id AND c.catalog_public = 1
      WHERE r.company_id = ? AND r.id = ? AND ${catalogIsPriced}`).bind(companyId, itemId).first();
    const object = item?.photo_key && await env.COMPANY_ASSETS.get(item.photo_key);
    if (!object) return fail('Foto não encontrada.', 404);
    return new Response(object.body, { headers: {
      ...publicCatalogHeaders,
      'Content-Type': object.httpMetadata.contentType,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    } });
  }

  const url = new URL(request.url);
  const limit = Number(url.searchParams.get('limit') ?? '50');
  const cursor = url.searchParams.get('cursor') ?? '';
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
      (cursor && !new RegExp('^' + catalogIdPattern + '$').test(cursor))) {
    return fail('Use um cursor válido e um limite entre 1 e 100.', 400);
  }
  const result = await db.prepare(`WITH catalog AS (
      SELECT r.id, r.name, r.photo_key, p.prices, 'product' AS type FROM recipes r
      JOIN recipe_sale_prices p ON p.recipe_id = r.id WHERE r.company_id = ?
      UNION ALL
      SELECT id, name, NULL, prices, 'combo' FROM combos WHERE company_id = ?
    )
    SELECT id, name, type, photo_key IS NOT NULL AS has_photo,
      json_extract(prices, '$.store') AS price_cents
    FROM catalog WHERE ${catalogIsPriced} AND id > ?
      AND (? IS NULL OR id = ?) AND EXISTS (SELECT 1 FROM companies WHERE id = ? AND catalog_public = 1)
    ORDER BY id LIMIT ?`).bind(companyId, companyId, itemId ? '' : cursor, itemId ?? null,
      itemId ?? null, companyId, itemId ? 1 : limit + 1).all();
  const items = result.results.slice(0, limit).map(item => ({
    id: item.id,
    type: item.type,
    name: item.name,
    priceCents: item.price_cents,
    imageUrl: item.has_photo ? url.origin + '/api/public/v1/catalog/' + companyId + '/items/' + item.id + '/photo' : null
  }));
  if (itemId && !items.length) return fail('Produto não encontrado.', 404);
  const context = { company, currency: 'BRL' };
  const data = itemId ? { ...context, item: items[0] } : {
    ...context, items, nextCursor: result.results.length > limit ? items.at(-1).id : null
  };
  return json(data, 200, publicCatalogHeaders);
}

async function handle({ request, env, params }) {
  const route = (Array.isArray(params.path) ? params.path : [params.path]).join('/');
  if (route.startsWith('public/')) return publicCatalog(request, env, route);
  const method = request.method;
  if (method !== 'GET' && method !== 'POST') return problem('Método inválido.', 405);
  if (method === 'POST' && request.headers.get('Origin') !== new URL(request.url).origin) {
    return problem('Origem inválida.', 403);
  }
  const db = env.DB;
  if (method === 'POST' && (route === 'register' || route === 'login')) return authenticate(request, db, route === 'register');

  const token = request.headers.get('Cookie')?.match(/(?:^|;\s*)__Host-axia_session=([0-9a-f]{64})(?:;|$)/)?.[1];
  const tokenHash = token && await digest(token);
  if (method === 'POST' && route === 'logout') {
    if (tokenHash) await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return json({ ok: true }, 200, { 'Set-Cookie': sessionHeader('', 0) });
  }
  const session = tokenHash && await db.prepare('SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?')
    .bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  if (!session) return route === 'session' && method === 'GET' ? json({ signedIn: false }) : problem('Entre novamente.', 401);

  const id = session.user_id;
  const company = await db.prepare(`
    SELECT c.* FROM companies c JOIN users u ON u.id = c.owner_id
    WHERE c.owner_id = ?
    ORDER BY CASE WHEN c.id = u.active_company_id THEN 0 ELSE 1 END, c.created_at, c.id
    LIMIT 1
  `).bind(id).first();
  if (route === 'overview' && method === 'GET') return workspaceOverview(db, company);
  if (route === 'customers') return handleCustomers(request, db, company);
  if (['cash-flow', 'cash-checkout', 'cash-payment', 'cash-void'].includes(route)) return handleCashFlow(request, db, route, company);
  if (route === 'sales-catalog' || route === 'recipe-sale-prices' || route === 'combos') return handleSales(request, db, route, company);
  const recipePhoto = route.match(/^recipes\/([0-9a-f-]{36})\/photo$/);
  if (recipePhoto) return handleCatalogPhoto(request, env, company, 'recipes', recipePhoto[1]);
  if (route === 'recipes' || route === 'platform-rates') return handleRecipes(request, db, route, company);
  if (route === 'services' || route.startsWith('services/')) return handleServices(request, env, route, company);
  if (route === 'products' || route.startsWith('products/')) return handleProducts({ request, env }, route, company);
  if (method === 'GET' && route === 'companies') {
    const rows = await db.prepare('SELECT * FROM companies WHERE owner_id = ? ORDER BY created_at, id').bind(id).all();
    return json({ companies: rows.results.map(companyView), activeId: company?.id || null });
  }
  if (method === 'POST' && route === 'companies') {
    const data = await bodyOf(request);
    const name = typeof data?.name === 'string' ? data.name.trim() : '';
    if (!name || name.length > 80 || !industries.includes(data.industry) ||
        typeof data.id !== 'string' || !/^[0-9a-f-]{36}$/.test(data.id)) return problem('Informe o nome e o ramo da empresa.');
    await db.prepare('INSERT INTO companies (id, owner_id, name, industry) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO NOTHING')
      .bind(data.id, id, name, data.industry).run();
    const created = await db.prepare('SELECT * FROM companies WHERE id = ? AND owner_id = ?').bind(data.id, id).first();
    return created ? json({ company: companyView(created) }, 201) : problem('Não foi possível criar a empresa.', 409);
  }
  if (method === 'POST' && route === 'active-company') {
    const data = await bodyOf(request);
    if (typeof data?.companyId !== 'string' || data.companyId.length > 64) return problem('Escolha uma empresa.');
    const selected = await db.prepare('SELECT * FROM companies WHERE id = ? AND owner_id = ?').bind(data.companyId, id).first();
    if (!selected) return problem('Empresa não encontrada.', 404);
    await db.prepare('UPDATE users SET active_company_id = ? WHERE id = ?').bind(selected.id, id).run();
    return json({ company: companyView(selected) });
  }
  if (method === 'POST' && route === 'company-settings') {
    const data = await bodyOf(request);
    if (!company || company.id !== data?.companyId) return problem('A empresa ativa mudou. Abra as configurações de novo.', 409);
    const name = typeof data.name === 'string' ? data.name.trim() : '';
    if (!name || name.length > 80 || !industries.includes(data.industry)) return problem('Informe o nome e o ramo da empresa.');
    if (data.palette !== undefined && !validCompanyPalette(data.palette)) return problem('Escolha três cores válidas.');
    const palette = data.palette ? encodeCompanyPalette(data.palette) : company.palette;
    if (data.catalogPublic !== undefined && typeof data.catalogPublic !== 'boolean') {
      return problem('Escolha se o catálogo deve ficar público.');
    }
    const updated = await db.prepare(`UPDATE companies SET name = ?, industry = ?, palette = ?,
      catalog_public = COALESCE(?, catalog_public) WHERE id = ? AND owner_id = ? RETURNING *`)
      .bind(name, data.industry, palette, data.catalogPublic === undefined ? null : Number(data.catalogPublic), company.id, id).first();
    return json({ company: companyView(updated) });
  }
  if (method === 'GET' && route === 'session') {
    const draft = company ? null : await db.prepare('SELECT * FROM company_drafts WHERE user_id = ?').bind(id).first();
    return json({ signedIn: true, company: companyView(company), draft: companyView(draft) });
  }
  if (route === 'logo' || route === 'banner') {
    if (method === 'POST') return uploadImage(request, env, id, route, company);
    const requestedCompany = new URL(request.url).searchParams.get('companyId');
    const artwork = requestedCompany
      ? await db.prepare('SELECT logo_key, banner_key FROM companies WHERE id = ? AND owner_id = ?').bind(requestedCompany, id).first()
      : company || await db.prepare('SELECT logo_key, banner_key FROM company_drafts WHERE user_id = ?').bind(id).first();
    const key = route === 'logo' ? artwork?.logo_key : artwork?.banner_key;
    const object = key && await env.COMPANY_ASSETS.get(key);
    if (!object) return problem('Imagem não encontrada.', 404);
    return new Response(object.body, { headers: {
      'Content-Type': object.httpMetadata.contentType, 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff'
    } });
  }
  if (method === 'POST' && (route === 'draft' || route === 'company')) {
    if (company) return route === 'company' ? json({ company: companyView(company) }) : problem('A primeira empresa já foi criada.', 409);
    const data = await bodyOf(request);
    const name = typeof data?.name === 'string' ? data.name.trim() : '';
    const industry = data?.industry === '' || industries.includes(data?.industry) ? data.industry : null;
    if (!data || name.length > 80 || industry === null || (route === 'company' && (!name || !industry))) {
      return problem('Informe o nome e o ramo da empresa.');
    }
    if (data.palette !== undefined && !validCompanyPalette(data.palette)) return problem('Escolha três cores válidas.');
    const palette = data.palette ? encodeCompanyPalette(data.palette) : null;
    if (route === 'draft') {
      await db.prepare(`
        INSERT INTO company_drafts (user_id, name, industry, palette)
        SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM companies WHERE id = ?)
        ON CONFLICT(user_id) DO UPDATE SET name = excluded.name, industry = excluded.industry, palette = COALESCE(excluded.palette, company_drafts.palette)
      `).bind(id, name, industry, palette, id).run();
      return json({ ok: true });
    }
    await db.batch([
      db.prepare(`
        INSERT INTO companies (id, owner_id, name, industry, logo_key, banner_key, palette)
        SELECT ?, ?, ?, ?, draft.logo_key, draft.banner_key, COALESCE(?, draft.palette)
        FROM (SELECT 1) LEFT JOIN company_drafts AS draft ON draft.user_id = ?
        ON CONFLICT(id) DO NOTHING
      `).bind(id, id, name, industry, palette, id),
      db.prepare('DELETE FROM company_drafts WHERE user_id = ?').bind(id)
    ]);
    return json({ company: companyView(await db.prepare('SELECT * FROM companies WHERE id = ? AND owner_id = ?').bind(id, id).first()) }, 201);
  }
  return problem('Página não encontrada.', 404);
}

export async function onRequest(context) {
  try {
    return await handle(context);
  } catch (error) {
    console.error('Axia endpoint failed', error instanceof Error ? error.message : 'unknown error');
    return problem('Não foi possível concluir. Tente de novo.', 500);
  }
}
