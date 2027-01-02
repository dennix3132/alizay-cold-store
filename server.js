const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { Pool } = require('pg');
const express = require('express');

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;
const DATABASE_PATH = process.env.DATABASE_PATH || path.join(DATA_DIR, 'alizay.sqlite');
const DATABASE_URL = process.env.DATABASE_URL;
const IS_PRODUCTION = process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);
const SETUP_CODE = process.env.SETUP_CODE || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const blank = () => ({
  users: [],
  products: [],
  batches: [],
  sales: [],
  heldCarts: [],
  log: [],
  suppliers: ['Warehouse'],
  nextReceipt: 1,
  shop: {
    name: 'ALIZAY COLD STORE',
    address: '',
    phone: '',
    footer: 'Thank you for your business!'
  }
});
const pool = DATABASE_URL
  ? new Pool({ connectionString: DATABASE_URL, max: 5, connectionTimeoutMillis: 10000 })
  : null;
// Without this handler, a dropped idle connection would crash the process.
pool?.on('error', err => console.error('PostgreSQL idle connection error:', err.message));

// Several copies of this server can run at once, so records are always read from
// PostgreSQL and never kept in memory between requests.
async function readState() {
  const { rows } = await pool.query('SELECT value FROM app_state WHERE id = 1');
  if (!rows.length) throw new Error('The app_state record is missing.');
  return rows[0].value;
}

async function readUsers() {
  const { rows } = await pool.query("SELECT value->'users' AS users FROM app_state WHERE id = 1");
  if (!rows.length) throw new Error('The app_state record is missing.');
  return rows[0].users;
}

function publicState(state) {
  return {
    ...state,
    serverTime: Date.now(),
    heldCarts: Array.isArray(state.heldCarts) ? state.heldCarts : [],
    users: state.users.map(({ salt, hash, ...user }) => user)
  };
}

const app = express();
app.disable('x-powered-by');
// Vercel's proxy supplies the visitor's address, which the login limit relies on.
if (process.env.VERCEL) app.set('trust proxy', 1);
app.use(express.json({ limit: '4mb' }));

function uid() {
  return `${Date.now().toString(36)}${crypto.randomBytes(6).toString('hex')}`;
}

// Ghana time is the same as UTC, so the day does not depend on where the server runs.
function day(date = new Date()) {
  return new Date(date).toISOString().slice(0, 10);
}

function money(value) {
  return `GH₵${(value / 100).toLocaleString('en-GH', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function kg(value) {
  return `${+(value / 1000).toFixed(3)} kg`;
}

function units(value) {
  return `${value} ${value === 1 ? 'unit' : 'units'}`;
}

function roundedPurchaseCents(value) {
  return Math.ceil(value / 100) * 100;
}

function nextNo(values) {
  return Math.max(0, ...values.map(value => Number(String(value).replace(/\D/g, '')))) + 1;
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function safeEqual(left, right) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function signSession(userId) {
  const payload = `${userId}.${Date.now() + SESSION_TTL_MS}`;
  const signature = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return `${payload}.${signature}`;
}

async function verifySession(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [userId, expires, signature] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(`${userId}.${expires}`).digest('hex');
  if (!safeEqual(signature, expected) || Number(expires) <= Date.now()) return null;
  const { rows } = await pool.query(
    'SELECT user_id FROM sessions WHERE token = $1 AND expires_at > $2',
    [token, Date.now()]
  );
  return rows[0]?.user_id || null;
}

function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').filter(Boolean).map(part => {
    const separator = part.indexOf('=');
    return [part.slice(0, separator).trim(), decodeURIComponent(part.slice(separator + 1))];
  }));
}

async function setSession(res, userId) {
  const token = signSession(userId);
  await pool.query(
    'INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, $3) ON CONFLICT (token) DO NOTHING',
    [token, userId, Date.now() + SESSION_TTL_MS]
  );
  // Keep this as a browser-session cookie: refresh keeps it, closing the browser/app removes it.
  res.setHeader('Set-Cookie', `alizay_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/${IS_PRODUCTION ? '; Secure' : ''}`);
}

async function clearSession(req, res) {
  const token = parseCookies(req.headers.cookie).alizay_session;
  if (token) await pool.query('DELETE FROM sessions WHERE token = $1', [token]);
  res.setHeader('Set-Cookie', 'alizay_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}

// Counts the attempt before the password is checked, so parallel guesses cannot slip past.
async function countLoginAttempt(key) {
  const now = Date.now();
  const { rows } = await pool.query(`
    INSERT INTO login_attempts AS a (key, count, last_at) VALUES ($1, 1, $2)
    ON CONFLICT (key) DO UPDATE SET
      count = CASE WHEN a.last_at <= $3 THEN 1 ELSE LEAST(a.count + 1, $4::int + 1) END,
      last_at = CASE WHEN a.last_at > $3 AND a.count >= $4::int THEN a.last_at ELSE $2 END
    RETURNING count, last_at
  `, [key, now, now - LOGIN_WINDOW_MS, MAX_LOGIN_ATTEMPTS]);
  return {
    count: rows[0].count,
    retryAfterSeconds: Math.max(1, Math.ceil((Number(rows[0].last_at) + LOGIN_WINDOW_MS - now) / 1000))
  };
}

async function requestUser(req) {
  const userId = await verifySession(parseCookies(req.headers.cookie).alizay_session);
  if (!userId) return null;
  const users = await readUsers();
  return users.find(candidate => candidate.id === userId && candidate.active) || null;
}

async function requireUser(req, res) {
  const user = await requestUser(req);
  if (!user) {
    res.status(401).json({ error: 'Please log in again.' });
    return null;
  }
  return user;
}

async function requireAdmin(req, res) {
  const user = await requireUser(req, res);
  if (!user) return null;
  if (user.role !== 'ADMIN') {
    res.status(403).json({ error: 'Admin access is required.' });
    return null;
  }
  return user;
}

function error(res, status, message) {
  res.status(status).json({ error: message });
}

// Marks a message as safe to show, so the person sees what to correct.
function invalid(message) {
  return Object.assign(new Error(message), { invalidInput: true });
}

function validateText(value, label, max = 100) {
  if (typeof value !== 'string' || !value.trim()) throw invalid(`${label} is required.`);
  if (value.trim().length > max) throw invalid(`${label} is too long.`);
  return value.trim();
}

function positiveNumber(value, label) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) throw invalid(`Enter a valid ${label}.`);
  return number;
}

function wholeNumber(value, label) {
  const number = positiveNumber(value, label);
  if (!Number.isInteger(number)) throw invalid(`Enter a whole number for the ${label}.`);
  return number;
}

// A product is counted in units or by weight, as chosen when its stock was received.
// Older products have no choice saved: sausages and gizzard use units, the rest use weight.
function isUnitProduct(product) {
  if (product.soldBy) return product.soldBy === 'unit';
  return product.category.toLowerCase() === 'sausages' || product.name.toLowerCase().includes('gizzard');
}

function addLog(state, user, type, details) {
  state.log.unshift({ at: Date.now(), staff: user?.name || 'System', type, details });
  state.log = state.log.slice(0, 500);
}

function productById(state, id) {
  const product = state.products.find(candidate => candidate.id === id);
  if (!product) throw new Error('Product not found.');
  return product;
}

function liveBatches(state, productId, box = 0) {
  const product = state.products.find(candidate => candidate.id === productId);
  return state.batches
    .filter(batch => batch.product === productId
      && batch.left > 0
      && (!box || (batch.box || product?.box || 0) === box))
    .sort((a, b) => a.received.localeCompare(b.received));
}

function available(state, productId, box = 0) {
  return liveBatches(state, productId, box).reduce((total, batch) => total + batch.left, 0);
}

function availableUnits(state, productId) {
  return state.batches
    .filter(batch => batch.product === productId && batch.unitLeft > 0)
    .reduce((total, batch) => total + batch.unitLeft, 0);
}

// Takes stock from the oldest deliveries first. `key` is 'units' or 'grams'.
function takeStock(state, product, key, quantity, box = 0) {
  const inUnits = key === 'units';
  const stock = inUnits ? availableUnits(state, product.id) : available(state, product.id, box);
  if (quantity > stock) {
    throw new Error(inUnits
      ? `Only ${stock} units of ${product.name} available.`
      : `Only ${kg(stock)} of ${product.name} available${box ? ` in ${kg(box)} boxes` : ''}.`);
  }
  const batches = inUnits
    ? state.batches.filter(batch => batch.product === product.id && batch.unitLeft > 0).sort((a, b) => a.received.localeCompare(b.received))
    : liveBatches(state, product.id, box);
  const from = [];
  let cost = 0;
  let remaining = quantity;
  for (const batch of batches) {
    if (!remaining) break;
    const take = Math.min(remaining, inUnits ? batch.unitLeft : batch.left);
    if (inUnits) batch.unitLeft -= take;
    else batch.left -= take;
    remaining -= take;
    cost += take * (batch.cost || 0) / (inUnits ? 1 : 1000);
    from.push({ batch: batch.id, [key]: take, cost: batch.cost || 0 });
  }
  return { from, cost };
}

// How a recorded line was sold: in kg, in units, or in boxes, with its price for one of those.
function soldAs(item) {
  if (item.unitBoxes) return { measure: 'box', quantity: item.unitBoxes, price: item.boxPrice, size: item.units / item.unitBoxes };
  if (item.units) return { measure: 'unit', quantity: item.units, price: item.price, size: 1 };
  if (item.box) return { measure: 'box', quantity: item.grams / item.box, price: item.boxPrice || Math.round(item.box * item.price / 1000), size: item.box };
  return { measure: 'kg', quantity: item.grams / 1000, price: item.price, size: 1000 };
}

function quantityText(item) {
  const sold = soldAs(item);
  const boxes = sold.quantity === 1 ? 'box' : 'boxes';
  if (item.unitBoxes) return `${sold.quantity} ${boxes} (${units(item.units)})`;
  if (item.units) return units(item.units);
  if (item.box) return `${+sold.quantity.toFixed(2)} × ${kg(item.box)} ${boxes}`;
  return kg(item.grams);
}

// Locks the shop record while it changes, so two sales can never overwrite each other.
// The response is only sent once PostgreSQL has confirmed the save.
async function transaction(req, res, mutation, { revokeSessionsFor } = {}) {
  let client;
  let result;
  let broken;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT value FROM app_state WHERE id = 1 FOR UPDATE');
    if (!rows.length) throw new Error('The app_state record is missing.');
    const state = rows[0].value;
    try {
      result = mutation(state);
    } catch (err) {
      await client.query('ROLLBACK');
      return error(res, 400, err.message || 'The request could not be completed.');
    }
    await client.query(
      'UPDATE app_state SET value = $1::jsonb, updated_at = $2 WHERE id = 1',
      [JSON.stringify(state), Date.now()]
    );
    if (revokeSessionsFor) await client.query('DELETE FROM sessions WHERE user_id = $1', [revokeSessionsFor]);
    await client.query('COMMIT');
  } catch (err) {
    broken = err;
    console.error('PostgreSQL save failed:', err);
    return error(res, 503, 'The save could not be confirmed. Reload the page and check your records before trying again.');
  } finally {
    // A connection that failed part-way is discarded, which also rolls back its work.
    client?.release(broken);
  }
  res.json(result);
}

app.get('/api/state', async (req, res) => {
  const user = await requireUser(req, res);
  if (!user) return;
  res.json(publicState(await readState()));
});

app.get('/api/session', async (req, res) => {
  const user = await requestUser(req);
  const users = await readUsers();
  res.json({
    user: user ? { id: user.id, name: user.name, username: user.username, role: user.role } : null,
    needsSetup: users.length === 0,
    setupCodeRequired: users.length === 0 && (IS_PRODUCTION || Boolean(SETUP_CODE))
  });
});

app.post('/api/auth/setup', async (req, res) => {
  try {
    if (IS_PRODUCTION && !SETUP_CODE) return error(res, 403, 'Set SETUP_CODE on the server before creating the admin account.');
    if (SETUP_CODE && !safeEqual(String(req.body.setupCode || ''), SETUP_CODE)) return error(res, 403, 'Wrong setup code.');
    const name = validateText(req.body.name, 'Name');
    const username = validateText(req.body.username, 'Username', 50).toLowerCase();
    const password = String(req.body.password || '');
    if (password.length < 6) return error(res, 400, 'Password needs at least 6 characters.');
    const user = { id: uid(), name, username, role: 'ADMIN', phone: '', salt: crypto.randomBytes(16).toString('hex'), hash: '', active: true };
    user.hash = hashPassword(password, user.salt);
    return transaction(req, res, state => {
      if (state.users.length) throw new Error('An admin account already exists.');
      state.users.push(user);
      addLog(state, user, 'INITIAL_ADMIN_CREATED', `${name} created as the first admin`);
      return { user: { id: user.id, name, username, role: user.role } };
    });
  } catch (err) {
    error(res, 400, err.message);
  }
});

app.post('/api/auth/login', async (req, res) => {
  let username;
  try {
    username = validateText(req.body.username, 'Username', 50).toLowerCase();
  } catch (err) {
    return error(res, 400, err.message);
  }
  const password = String(req.body.password || '');
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const attemptKey = `${ip}:${username}`;
  const attempt = await countLoginAttempt(attemptKey);
  if (attempt.count > MAX_LOGIN_ATTEMPTS) {
    res.setHeader('Retry-After', String(attempt.retryAfterSeconds));
    return error(res, 429, 'Too many login attempts. Try again later.');
  }
  const user = (await readUsers()).find(candidate => candidate.username.toLowerCase() === username);
  if (!user || !user.active || !safeEqual(user.hash, hashPassword(password, user.salt))) {
    if (attempt.count >= MAX_LOGIN_ATTEMPTS) res.setHeader('Retry-After', String(attempt.retryAfterSeconds));
    return error(res, 401, 'Wrong username or password.');
  }
  await pool.query('DELETE FROM login_attempts WHERE key = $1', [attemptKey]);
  await setSession(res, user.id);
  res.json({ user: { id: user.id, name: user.name, username: user.username, role: user.role } });
});

app.post('/api/auth/logout', async (req, res) => {
  await clearSession(req, res);
  res.status(204).end();
});

app.post('/api/users', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const name = validateText(req.body.name, 'Name');
  const username = validateText(req.body.username, 'Username', 50).toLowerCase();
  const password = String(req.body.password || '');
  const role = req.body.role === 'ADMIN' ? 'ADMIN' : 'STAFF';
  if (password.length < 6) return error(res, 400, 'Password needs at least 6 characters.');
  await transaction(req, res, state => {
    if (state.users.some(user => user.username.toLowerCase() === username)) throw new Error('That username is taken.');
    const user = { id: uid(), name, username, role, phone: String(req.body.phone || '').trim(), salt: crypto.randomBytes(16).toString('hex'), hash: '', active: true };
    user.hash = hashPassword(password, user.salt);
    state.users.push(user);
    addLog(state, actor, 'ACCOUNT_CREATED', `${name} (${role})`);
    return { user: { id: user.id, name, username, role } };
  });
});

app.patch('/api/users/:id/password', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const password = String(req.body.password || '');
  if (password.length < 6) return error(res, 400, 'Password needs at least 6 characters.');
  await transaction(req, res, state => {
    const user = state.users.find(candidate => candidate.id === req.params.id);
    if (!user) throw new Error('Account not found.');
    user.salt = crypto.randomBytes(16).toString('hex');
    user.hash = hashPassword(password, user.salt);
    addLog(state, actor, 'PASSWORD_CHANGED', user.name);
    return { ok: true };
  }, { revokeSessionsFor: req.params.id });
});

app.patch('/api/users/:id/toggle', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  if (actor.id === req.params.id) return error(res, 400, 'You cannot disable your own account.');
  await transaction(req, res, state => {
    const user = state.users.find(candidate => candidate.id === req.params.id);
    if (!user) throw new Error('Account not found.');
    user.active = !user.active;
    addLog(state, actor, user.active ? 'ACCOUNT_ENABLED' : 'ACCOUNT_DISABLED', user.name);
    return { ok: true };
  }, { revokeSessionsFor: req.params.id });
});

app.put('/api/products/:id', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const category = validateText(req.body.category, 'Category', 50);
  const price = req.body.price ? Math.round(positiveNumber(req.body.price, 'price') * 100) : 0;
  const unitPrice = req.body.unitPrice ? Math.round(positiveNumber(req.body.unitPrice, 'unit price') * 100) : 0;
  const boxPrice = req.body.boxPrice ? Math.round(positiveNumber(req.body.boxPrice, 'box price') * 100) : 0;
  const box = req.body.box ? Math.round(positiveNumber(req.body.box, 'box weight') * 1000) : 0;
  const unitsPerBox = req.body.unitsPerBox ? wholeNumber(req.body.unitsPerBox, 'number of units in a box') : 0;
  await transaction(req, res, state => {
    const product = productById(state, req.params.id);
    // Changing the category never changes how existing stock is counted.
    const unitAllowed = isUnitProduct(product);
    product.soldBy = unitAllowed ? 'unit' : 'kg';
    product.category = category;
    if(!unitAllowed || price) product.price = price;
    product.unitPrice = unitAllowed ? unitPrice : 0;
    if (unitAllowed && boxPrice && !unitsPerBox) throw new Error(`Enter how many units are in a box of ${product.name}.`);
    product.boxPrice = boxPrice;
    if (unitAllowed) product.unitsPerBox = unitsPerBox;
    else product.box = box;
    addLog(state, actor, 'PRICE_UPDATED', `${product.name}: ${unitAllowed ? `${money(product.unitPrice)}/unit` : `${money(product.price)}/kg`}`);
    return { ok: true };
  });
});

app.delete('/api/products/:id', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    const product = productById(state, req.params.id);
    // Sales keep their own copy of the name, price and cost, so they stay complete.
    if (product.sample) {
      state.sales.forEach(sale => sale.items.forEach(item => { if (item.product === product.id) item.sample = true; }));
    }
    state.heldCarts = Array.isArray(state.heldCarts)
      ? state.heldCarts.filter(held => !held.lines?.some(line => line.product === product.id))
      : [];
    state.batches = state.batches.filter(batch => batch.product !== product.id);
    state.products = state.products.filter(candidate => candidate.id !== product.id);
    addLog(state, actor, 'PRODUCT_DELETED', product.name);
    return { ok: true };
  });
});

app.post('/api/batches', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const name = validateText(req.body.product, 'Product');
  const receiveMode = req.body.mode === 'new' ? 'new' : 'existing';
  const brand = String(req.body.brand || '').trim().slice(0, 100);
  const category = String(req.body.category || '').trim();
  const sameProduct = candidate =>
    candidate.name.toLowerCase() === name.toLowerCase() &&
    String(candidate.brand || '').toLowerCase() === brand.toLowerCase() &&
    (!category || candidate.category.toLowerCase() === category.toLowerCase());
  const existingProduct = (await readState()).products.find(sameProduct);
  if (receiveMode === 'existing' && !existingProduct) {
    return error(res, 400, 'Choose an existing product. It was not found.');
  }
  if (receiveMode === 'new') {
    if (actor.role !== 'ADMIN') return error(res, 403, 'Only an admin can create new stock.');
    if (existingProduct) return error(res, 400, 'This product already exists. Use Add to existing stock.');
  }
  const invoice = validateText(req.body.invoice, 'Invoice number', 100);
  const unitPrice = req.body.unitPrice ? Math.round(positiveNumber(req.body.unitPrice, 'unit price') * 100) : 0;
  const boxPrice = req.body.boxPrice ? Math.round(positiveNumber(req.body.boxPrice, 'box price') * 100) : 0;
  const received = String(req.body.received || '');
  if (!received) return error(res, 400, 'Select the received date.');
  // 'unitbox' is a box of units. A page opened before this option existed sends 'box' with unitsPerBox.
  const sentUnit = req.body.unit === 'box' && Number(req.body.unitsPerBox) > 0 ? 'unitbox' : req.body.unit;
  const unit = ['box', 'unitbox', 'unit'].includes(sentUnit) ? sentUnit : 'kg';
  const inBoxes = unit === 'box' || unit === 'unitbox';
  const inUnits = unit === 'unitbox' || unit === 'unit';
  const quantity = positiveNumber(req.body.quantity, 'quantity');
  const costInput = positiveNumber(req.body.cost, inBoxes ? 'cost per box' : 'total cost');
  const cost = inBoxes ? Math.round(costInput * quantity * 100) : Math.round(costInput * 100);
  const box = unit === 'box' ? Math.round(positiveNumber(req.body.boxKg, 'box weight') * 1000) : 0;
  // The weight of a box of units is kept for information; its stock is still counted in units.
  const unitBoxWeight = unit === 'unitbox' && req.body.boxKg ? Math.round(positiveNumber(req.body.boxKg, 'box weight') * 1000) : 0;
  const unitsPerBox = unit === 'unitbox' ? wholeNumber(req.body.unitsPerBox, 'number of units in a box') : 0;
  if (inUnits && !Number.isInteger(quantity)) return error(res, 400, `Enter a whole number of ${unitsPerBox ? 'boxes' : 'units'}.`);
  const unitCount = inUnits ? quantity * (unitsPerBox || 1) : 0;
  const grams = unitCount ? 0 : Math.round((unit === 'box' ? quantity * box / 1000 : quantity) * 1000);
  const unitBoxText = `${quantity} ${quantity === 1 ? 'box' : 'boxes'} (${units(unitCount)}${unitBoxWeight ? `, ${kg(unitBoxWeight)} per box` : ''})`;
  if (!unitCount && !grams) return error(res, 400, 'Quantity is too small.');
  await transaction(req, res, state => {
    let product = state.products.find(sameProduct);
    if (receiveMode === 'existing' && !product) throw new Error('Choose an existing product. It was not found.');
    // A new invoice becomes its own batch. Repeating an invoice tops up the batch it created.
    const invoiceBatches = state.batches.filter(batch => String(batch.invoice || '').toLowerCase() === invoice.toLowerCase());
    const existingBatch = receiveMode === 'existing'
      ? invoiceBatches.find(batch => batch.product === product.id)
      : undefined;
    if (invoiceBatches.length && !existingBatch) throw new Error('That invoice number has already been used.');
    const soldBy = inUnits ? 'unit' : 'kg';
    if (product && isUnitProduct(product) !== inUnits) {
      // Mixing the two would leave stock that cannot be sold, so switching waits until none is left.
      if (state.batches.some(batch => batch.product === product.id && (batch.left > 0 || batch.unitLeft > 0))) {
        throw new Error(`${product.name} still has stock counted ${inUnits ? 'in kg. Choose Boxes (kg)' : 'in units. Choose Boxes (Units)'}.`);
      }
      product.boxPrice = 0;
    }
    if (!product) {
      if (actor.role !== 'ADMIN') throw new Error('Only an admin can create a new product.');
      const unitAllowedCategory=validateText(req.body.category || 'General', 'Category', 50);
      product = {
        id: uid(),
        sku: `ALZ-${String(nextNo(state.products.map(candidate => candidate.sku))).padStart(3, '0')}`,
        name,
        category: unitAllowedCategory,
        brand,
        price: req.body.price ? Math.round(positiveNumber(req.body.price, 'selling price per kg') * 100) : 0,
        soldBy,
        unitPrice: inUnits ? unitPrice : 0,
        boxPrice,
        box: 0
      };
      state.products.push(product);
    } else {
      if (brand) product.brand = brand;
      product.soldBy = soldBy;
      if(inUnits&&unitPrice) product.unitPrice = unitPrice;
      if(!inUnits) product.unitPrice = 0;
      if(boxPrice) product.boxPrice = boxPrice;
      if (actor.role === 'ADMIN') {
        if(req.body.price) product.price = Math.round(positiveNumber(req.body.price, 'selling price per kg') * 100);
      }
    }
    if (box && receiveMode !== 'existing') {
      state.batches.forEach(batch => {
        if (batch.product === product.id && !batch.box && product.box) batch.box = product.box;
      });
      product.box = box;
    }
    if (unitsPerBox) product.unitsPerBox = unitsPerBox;
    if (unitBoxWeight) product.box = unitBoxWeight;
    const supplier = 'Warehouse';
    if (supplier && !state.suppliers.includes(supplier)) state.suppliers.push(supplier);
    if (existingBatch) {
      existingBatch.received = received;
      existingBatch.supplier = supplier;
      existingBatch.total = (existingBatch.total || 0) + cost;
      if (unitCount) {
        existingBatch.unitCount = (existingBatch.unitCount || 0) + unitCount;
        existingBatch.unitLeft = (existingBatch.unitLeft || 0) + unitCount;
        existingBatch.qty = existingBatch.qty || 0;
        existingBatch.left = existingBatch.left || 0;
        existingBatch.cost = existingBatch.unitCount ? existingBatch.total / existingBatch.unitCount : cost / unitCount;
      } else {
        existingBatch.qty = (existingBatch.qty || 0) + grams;
        existingBatch.left = (existingBatch.left || 0) + grams;
        existingBatch.cost = existingBatch.qty ? existingBatch.total * 1000 / existingBatch.qty : cost * 1000 / grams;
      }
      if (box || unitBoxWeight) existingBatch.box = existingBatch.box || box || unitBoxWeight;
      if (unitsPerBox) existingBatch.unitsPerBox = existingBatch.unitsPerBox || unitsPerBox;
      addLog(state, actor, 'STOCK_RECEIVED', box
        ? `${quantity} × ${kg(box)} boxes added to ${product.name}`
        : unitCount
          ? `${unitsPerBox ? unitBoxText : units(unitCount)} added to ${product.name}`
          : `${kg(grams)} added to ${product.name}`);
      return { ok: true };
    }
    const batch = {
      id: uid(),
      code: `B${String(nextNo(state.batches.map(candidate => candidate.code))).padStart(4, '0')}`,
      product: product.id,
      supplier,
      invoice,
      received,
      qty: grams,
      left: grams,
      cost: grams ? cost * 1000 / grams : cost / unitCount,
      total: cost,
      ...(unitCount ? { unitCount, unitLeft: unitCount } : {}),
      ...(unitsPerBox ? { unitsPerBox } : {}),
      ...(box || unitBoxWeight ? { box: box || unitBoxWeight } : {})
    };
    state.batches.push(batch);
    addLog(state, actor, 'STOCK_RECEIVED', box ? `${grams / box} × ${kg(box)} boxes of ${product.name}` : `${unitsPerBox ? unitBoxText : unitCount ? units(unitCount) : kg(grams)} of ${product.name}`);
    return { ok: true };
  });
});

app.post('/api/held-carts', async (req, res) => {
  const actor = await requireUser(req, res);
  if (!actor) return;
  const lines = Array.isArray(req.body.lines) ? req.body.lines : [];
  if (!lines.length) return error(res, 400, 'Add at least one product.');
  await transaction(req, res, state => {
    if (!Array.isArray(state.heldCarts)) state.heldCarts = [];
    const held = {
      id: uid(),
      at: Date.now(),
      staff: actor.name,
      customer: String(req.body.customer || '').trim(),
      payment: ['Cash', 'Mobile Money'].includes(req.body.payment) ? req.body.payment : 'Cash',
      paid: req.body.paid === '' || req.body.paid == null ? '' : String(req.body.paid),
      lines: lines.map(line => ({
        product: String(line.product || ''),
        name: String(line.name || ''),
        units: Number(line.units) || 0,
        unitBoxes: Number(line.unitBoxes) || 0,
        unitsPerBox: Number(line.unitsPerBox) || 0,
        grams: Number(line.grams) || 0,
        box: Number(line.box) || 0,
        price: Number(line.price) || 0,
        unitPrice: Number(line.unitPrice) || 0,
        boxPrice: Number(line.boxPrice) || 0,
        qtyText: String(line.qtyText || ''),
        amount: Number(line.amount) || 0
      }))
    };
    state.heldCarts.unshift(held);
    addLog(state, actor, 'CART_HELD', `${held.customer || 'Walk-in customer'}: ${held.lines.length} item${held.lines.length === 1 ? '' : 's'} held`);
    return { heldCart: held };
  });
});

app.delete('/api/held-carts/:id', async (req, res) => {
  const actor = await requireUser(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    if (!Array.isArray(state.heldCarts)) state.heldCarts = [];
    const index = state.heldCarts.findIndex(held => held.id === req.params.id);
    if (index < 0) throw new Error('Held cart not found.');
    const held = state.heldCarts.splice(index, 1)[0];
    addLog(state, actor, 'HELD_CART_REMOVED', `${held.customer || 'Walk-in customer'}: held cart removed`);
    return { ok: true };
  });
});

app.post('/api/sales', async (req, res) => {
  const actor = await requireUser(req, res);
  if (!actor) return;
  const lines = Array.isArray(req.body.lines) ? req.body.lines : [];
  if (!lines.length) return error(res, 400, 'Add at least one product.');
  await transaction(req, res, state => {
    let cost = 0;
    let total = 0;
    for (const line of [...lines].sort((a, b) => Number(!!b.box) - Number(!!a.box))) {
      const product = productById(state, line.product);
      if (line.units) {
        if (!isUnitProduct(product)) throw new Error(`${product.name} is not sold in units. Remove it and add it again.`);
        const units = Math.floor(positiveNumber(line.units, 'unit quantity'));
        if (units !== Number(line.units)) throw new Error('Use a whole number of units.');
        const unitPrice = Math.round(positiveNumber(line.unitPrice || product.unitPrice, 'unit price'));
        if (!product.unitPrice || product.unitPrice !== unitPrice) throw new Error(`The unit price of ${product.name} has changed. Remove it and add it again.`);
        const boxes = line.unitBoxes ? wholeNumber(line.unitBoxes, 'number of boxes') : 0;
        const boxPrice = product.boxPrice || (product.unitsPerBox || 0) * product.unitPrice;
        if (boxes && (units !== boxes * product.unitsPerBox || Number(line.boxPrice) !== boxPrice)) {
          throw new Error(`The box size or price of ${product.name} has changed. Remove it and add it again.`);
        }
        const lineAmount = roundedPurchaseCents(boxes ? boxes * boxPrice : units * product.unitPrice);
        line.amount = lineAmount;
        line.name = product.name;
        line.price = product.unitPrice;
        const unitText = `${units} ${units === 1 ? 'unit' : 'units'}`;
        line.qtyText = boxes ? `${boxes} ${boxes === 1 ? 'box' : 'boxes'} (${unitText})` : unitText;
        total += lineAmount;
        const taken = takeStock(state, product, 'units', units);
        line.from = taken.from;
        cost += taken.cost;
        continue;
      }
      const box = line.box ? Math.round(positiveNumber(line.box, 'box weight')) : 0;
      const price = Math.round(positiveNumber(line.price, 'price'));
      if (box && line.boxPrice) {
        const boxPrice = Math.round(positiveNumber(line.boxPrice, 'box price'));
        const currentBoxPrice = product.boxPrice || Math.round(box * product.price / 1000);
        if (currentBoxPrice !== boxPrice) throw new Error(`The box price of ${product.name} has changed. Remove it and add it again.`);
      } else if (product.price !== price) {
        throw new Error(`The price of ${product.name} has changed. Remove it and add it again.`);
      }
      const grams = Math.round(positiveNumber(line.grams, 'quantity'));
      const boxCount=box?grams/box:0;
      const boxAmount=product.boxPrice || Math.round(box*product.price/1000);
      const lineAmount = box
        ? roundedPurchaseCents(boxCount*boxAmount)
        : roundedPurchaseCents(grams*product.price/1000);
      line.amount = lineAmount;
      line.name = product.name;
      line.price = product.price;
      if (box) line.boxPrice = boxAmount;
      line.qtyText = box
        ? `${+(grams / box).toFixed(2)} × ${kg(box)} ${grams / box === 1 ? 'box' : 'boxes'}`
        : (typeof line.qtyText === 'string' && line.qtyText.length <= 100
          ? line.qtyText
          : `${+(grams / 1000).toFixed(3)} kg`);
      total += lineAmount;
      const taken = takeStock(state, product, 'grams', grams, box);
      line.from = taken.from;
      cost += taken.cost;
    }
    const payment = ['Cash', 'Mobile Money'].includes(req.body.payment) ? req.body.payment : 'Cash';
    const paidInput = req.body.paid === '' || req.body.paid == null ? NaN : Number(req.body.paid);
    if (!Number.isFinite(paidInput) || paidInput <= 0) {
      throw new Error(`Enter the amount tendered for the total of ${money(total)}.`);
    }
    const paid = Math.round(paidInput * 100);
    if (paid < total) throw new Error(`Amount given is less than the total of ${money(total)}.`);
    const sale = {
      id: uid(),
      no: `R${String(state.nextReceipt++).padStart(6, '0')}`,
      at: Date.now(),
      cashier: actor.name,
      customer: String(req.body.customer || '').trim() || 'Walk-in customer',
      payment,
      items: lines,
      total,
      paid,
      cost: Math.round(cost)
    };
    state.sales.unshift(sale);
    addLog(state, actor, 'SALE', `${sale.no}: ${money(total)} to ${sale.customer}`);
    return { sale };
  });
});

app.post('/api/sales/:id/void', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    const sale = state.sales.find(candidate => candidate.id === req.params.id);
    if (!sale || sale.voided) throw new Error('Already cancelled.');
    sale.voided = true;
    sale.items.forEach(item => item.from.forEach(allocation => {
      const batch = state.batches.find(candidate => candidate.id === allocation.batch);
      if (!batch) return;
      if (allocation.units) batch.unitLeft = (batch.unitLeft || 0) + allocation.units;
      if (allocation.grams) batch.left += allocation.grams;
    }));
    addLog(state, actor, 'SALE_CANCELLED', `${sale.no}: ${money(sale.total)}`);
    return { ok: true };
  });
});

// Corrects a recorded sale of any day. Only the differences move stock and cost, and every
// change is kept on the sale with who made it and why.
app.post('/api/sales/:id/adjust', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const reason = validateText(req.body.reason, 'Reason for the change', 300);
  const rows = Array.isArray(req.body.items) ? req.body.items : [];
  if (!rows.length) return error(res, 400, 'Keep at least one product, or cancel the sale instead.');
  const paid = Math.round(positiveNumber(req.body.paid, 'amount paid') * 100);
  await transaction(req, res, state => {
    const sale = state.sales.find(candidate => candidate.id === req.params.id);
    if (!sale) throw new Error('Sale not found.');
    if (sale.voided) throw new Error('This sale was cancelled, so it cannot be adjusted.');
    if ((sale.adjustments || []).length !== Number(req.body.version)) {
      throw new Error('This sale has been adjusted since you opened it. Close this form and open it again.');
    }
    const keyOf = item => (item.units ? 'units' : 'grams');
    const batchOf = allocation => state.batches.find(candidate => candidate.id === allocation.batch);
    const costOf = (key, quantity, rate) => quantity * rate / (key === 'units' ? 1 : 1000);

    // Older sales did not save the cost of each delivery used. Take it from the delivery, or share
    // out what is left of the sale's cost when the delivery itself has been deleted.
    let unexplained = sale.cost;
    let weight = 0;
    const unknown = [];
    for (const item of sale.items) {
      const key = keyOf(item);
      for (const allocation of item.from) {
        allocation.cost ??= batchOf(allocation)?.cost;
        if (allocation.cost == null) {
          const share = item.amount * allocation[key] / item[key];
          weight += share;
          unknown.push({ allocation, key, share });
        } else unexplained -= costOf(key, allocation[key], allocation.cost);
      }
    }
    for (const { allocation, key, share } of unknown) {
      allocation.cost = Math.max(0, unexplained) * share / weight / costOf(key, allocation[key], 1);
    }

    const before = { total: sale.total, cost: sale.cost, paid: sale.paid, payment: sale.payment, customer: sale.customer };
    const changes = [];
    let cost = sale.cost;
    const giveBack = (item, quantity) => {
      const key = keyOf(item);
      let remaining = quantity;
      for (const allocation of [...item.from].reverse()) {
        if (!remaining) break;
        const amount = Math.min(remaining, allocation[key]);
        const batch = batchOf(allocation);
        if (batch && key === 'units') batch.unitLeft = (batch.unitLeft || 0) + amount;
        if (batch && key === 'grams') batch.left += amount;
        allocation[key] -= amount;
        remaining -= amount;
        cost -= costOf(key, amount, allocation.cost);
      }
      item.from = item.from.filter(allocation => allocation[key] > 0);
    };
    const target = (measure, quantity, size, label) => {
      if (measure === 'kg' || size.weighed) {
        const grams = Math.round(positiveNumber(quantity, label) * size.each);
        if (!grams) throw new Error('Quantity is too small.');
        return grams;
      }
      return wholeNumber(quantity, label) * size.each;
    };

    const kept = new Map();
    for (const row of rows.filter(candidate => candidate.index != null)) {
      if (!sale.items[row.index] || kept.has(row.index)) throw new Error('The products of this sale could not be matched. Open it again.');
      kept.set(row.index, row);
    }
    // Everything coming back is returned first, so it can be used by what is added.
    const increases = [];
    sale.items.forEach((item, index) => {
      const row = kept.get(index);
      if (!row) {
        changes.push(`${item.name} (${item.qtyText}) removed`);
        giveBack(item, item[keyOf(item)]);
        return;
      }
      const key = keyOf(item);
      const sold = soldAs(item);
      const wanted = row.quantity == null ? item[key]
        : target(sold.measure, row.quantity, { each: sold.size, weighed: key === 'grams' }, `quantity of ${item.name}`);
      const price = row.price == null ? sold.price : Math.round(positiveNumber(row.price, `price of ${item.name}`) * 100);
      if (!price) throw new Error(`Enter a valid price of ${item.name}.`);
      const difference = wanted - item[key];
      if (!difference && price === sold.price) return;
      if (difference) {
        if (difference < 0) giveBack(item, -difference);
        else increases.push({ item, key, difference });
        const oldText = item.qtyText;
        item[key] = wanted;
        if (item.unitBoxes) item.unitBoxes = wanted / sold.size;
        item.qtyText = quantityText(item);
        changes.push(`${item.name}: ${oldText} → ${item.qtyText}`);
      }
      if (price !== sold.price) {
        changes.push(`${item.name}: ${money(sold.price)} → ${money(price)} per ${sold.measure}`);
        if (sold.measure === 'box') {
          item.boxPrice = price;
          if (key === 'grams') item.price = Math.round(price * 1000 / item.box);
        } else {
          item.price = price;
          if (item.unitPrice) item.unitPrice = price;
        }
      }
      item.amount = roundedPurchaseCents(Number((soldAs(item).quantity * price).toFixed(6)));
    });
    for (const { item, key, difference } of increases) {
      const product = state.products.find(candidate => candidate.id === item.product);
      if (!product) throw new Error(`${item.name} has been deleted from the products, so its quantity can only be reduced.`);
      const taken = takeStock(state, product, key, difference, item.box || 0);
      item.from.push(...taken.from);
      cost += taken.cost;
    }

    const items = sale.items.filter((item, index) => kept.has(index));
    for (const row of rows.filter(candidate => candidate.index == null)) {
      const product = productById(state, row.product);
      const byUnit = isUnitProduct(product);
      const measure = row.measure === 'box' ? 'box' : byUnit ? 'unit' : 'kg';
      let size = byUnit ? 1 : 1000;
      if (measure === 'box') {
        size = byUnit ? product.unitsPerBox : product.box || Math.min(...liveBatches(state, product.id).map(batch => batch.box).filter(Boolean));
        if (!Number.isFinite(size) || !size) throw new Error(`Set the box size of ${product.name} first (Product prices).`);
      }
      const price = Math.round(positiveNumber(row.price, `price of ${product.name}`) * 100);
      if (!price) throw new Error(`Enter a valid price of ${product.name}.`);
      const quantity = target(measure, row.quantity, { each: size, weighed: !byUnit }, `quantity of ${product.name}`);
      const taken = takeStock(state, product, byUnit ? 'units' : 'grams', quantity, !byUnit && measure === 'box' ? size : 0);
      cost += taken.cost;
      const boxed = measure === 'box';
      const item = byUnit
        ? { product: product.id, name: product.name, units: quantity, grams: 0, box: 0, unitBoxes: boxed ? quantity / size : 0, unitsPerBox: boxed ? size : 0, boxPrice: boxed ? price : 0, price: boxed ? product.unitPrice : price, unitPrice: boxed ? product.unitPrice : price }
        : { product: product.id, name: product.name, grams: quantity, box: boxed ? size : 0, ...(boxed ? { boxPrice: price } : {}), price: boxed ? Math.round(price * 1000 / size) : price };
      item.qtyText = quantityText(item);
      item.amount = roundedPurchaseCents(Number((soldAs(item).quantity * price).toFixed(6)));
      item.from = taken.from;
      items.push(item);
      changes.push(`${item.name} (${item.qtyText}) added`);
    }

    sale.items = items;
    sale.total = items.reduce((total, item) => total + item.amount, 0);
    sale.cost = Math.max(0, Math.round(cost));
    sale.customer = String(req.body.customer || '').trim().slice(0, 100) || 'Walk-in customer';
    if (['Cash', 'Mobile Money'].includes(req.body.payment)) sale.payment = req.body.payment;
    sale.paid = paid;
    if (paid < sale.total) throw new Error(`The amount paid is less than the new total of ${money(sale.total)}.`);
    if (sale.customer !== before.customer) changes.push(`Customer: ${before.customer} → ${sale.customer}`);
    if (sale.payment !== before.payment) changes.push(`Payment: ${before.payment} → ${sale.payment}`);
    if (sale.paid !== before.paid) changes.push(`Amount paid: ${money(before.paid)} → ${money(sale.paid)}`);
    if (!changes.length) throw new Error('Nothing has been changed yet.');
    if (sale.total !== before.total) changes.push(`Total: ${money(before.total)} → ${money(sale.total)}`);
    sale.adjustments = [...(sale.adjustments || []), { at: Date.now(), by: actor.name, reason, changes, before }];
    addLog(state, actor, 'SALE_ADJUSTED', `${sale.no}: ${changes.join('; ')}. Reason: ${reason}`);
    return { sale };
  });
});

app.post('/api/batches/:id/write-off', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    const batch = state.batches.find(candidate => candidate.id === req.params.id);
    if (!batch) throw new Error('Batch not found.');
    const product = productById(state, batch.product);
    addLog(state, actor, 'STOCK_REMOVED', `${batch.code}: ${batch.unitCount ? units(batch.unitLeft || 0) : kg(batch.left)} of ${product.name} removed`);
    batch.left = 0;
    batch.unitLeft = 0;
    return { ok: true };
  });
});

app.put('/api/shop', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    state.shop = {
      name: validateText(req.body.name, 'Shop name', 100),
      address: String(req.body.address || '').trim().slice(0, 200),
      phone: String(req.body.phone || '').trim().slice(0, 50),
      footer: String(req.body.footer || '').trim().slice(0, 200)
    };
    addLog(state, actor, 'SETTINGS_UPDATED', 'Receipt details updated');
    return { ok: true };
  });
});

const SAMPLES = [
  ['Mackerel (Salmon)', 'Fish', 28, 35, 20, 10, 180], ['Herrings', 'Fish', 22, 28, 20, 8, 150],
  ['Red fish', 'Fish', 35, 44, 20, 5, 160], ['Tilapia', 'Fish', 38, 48, 10, 6, 14],
  ['Chicken thighs', 'Chicken', 32, 40, 10, 12, 200], ['Chicken wings', 'Chicken', 36, 45, 10, 8, 200],
  ['Chicken back', 'Chicken', 18, 24, 10, 10, 120], ['Whole chicken', 'Chicken', 40, 50, 12, 5, 120],
  ['Gizzard', 'Chicken', 34, 43, 10, 4, 90], ['Turkey tails', 'Turkey', 38, 47, 10, 6, 150],
  ['Turkey wings', 'Turkey', 45, 56, 10, 4, 150], ['Beef', 'Meat', 70, 85, 20, 3, 60],
  ['Goat meat', 'Meat', 75, 92, 15, 2, 60], ['Pig feet', 'Meat', 24, 31, 10, 5, 90],
  ['Sausages', 'Sausages', 30, 39, 5, 10, 100]
];

app.post('/api/test-data', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    if (state.products.some(product => product.sample)) throw new Error('Test products are already loaded.');
    let count = 0;
    for (const [name, category, cost, price, boxKg, boxes, life] of SAMPLES) {
      if (state.products.some(product => product.name.toLowerCase() === name.toLowerCase())) continue;
      const unitAllowed=category === 'Sausages' || name.toLowerCase().includes('gizzard');
      const product = { id: uid(), sku: `ALZ-${String(nextNo(state.products.map(candidate => candidate.sku))).padStart(3, '0')}`, name, category, price: unitAllowed ? null : price * 100, box: boxKg * 1000, sample: true };
      if (unitAllowed) Object.assign(product, { unitPrice: 500, unitsPerBox: 10, boxPrice: 4800 });
      const grams = boxes * boxKg * 1000;
      const code = `B${String(nextNo(state.batches.map(candidate => candidate.code))).padStart(4, '0')}`;
      state.products.push(product);
      state.batches.push({
        id: uid(),
        code,
        product: product.id,
        supplier: 'Warehouse',
        invoice: `TEST-${code}`,
        received: day(),
        ...(unitAllowed
          ? { qty: 0, left: 0, cost: 350, total: boxes * 10 * 350, unitCount: boxes * 10, unitLeft: boxes * 10, unitsPerBox: 10 }
          : { qty: grams, left: grams, cost: cost * 100, box: boxKg * 1000 })
      });
      count++;
    }
    if (!state.suppliers.includes('Warehouse')) state.suppliers.push('Warehouse');
    addLog(state, actor, 'TEST_DATA_LOADED', `${count} test products added`);
    return { ok: true };
  });
});

app.delete('/api/test-data', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  await transaction(req, res, state => {
    const testIds = new Set(state.products.filter(product => product.sample).map(product => product.id));
    const removedSales = state.sales.filter(sale => sale.items.some(item => testIds.has(item.product) || item.sample));
    for (const sale of removedSales) {
      if (sale.voided) continue;
      for (const item of sale.items) {
        if (testIds.has(item.product)) continue;
        for (const allocation of item.from) {
          const batch = state.batches.find(candidate => candidate.id === allocation.batch);
          if (!batch) continue;
          if (allocation.units) batch.unitLeft = (batch.unitLeft || 0) + allocation.units;
          if (allocation.grams) batch.left += allocation.grams;
        }
      }
    }
    state.sales = state.sales.filter(sale => !removedSales.includes(sale));
    if (Array.isArray(state.heldCarts)) {
      state.heldCarts = state.heldCarts.filter(held => !held.lines?.some(line => testIds.has(line.product)));
    }
    state.batches = state.batches.filter(batch => !testIds.has(batch.product));
    state.products = state.products.filter(product => !testIds.has(product.id));
    if (!state.suppliers.includes('Warehouse')) state.suppliers.unshift('Warehouse');
    if (!state.sales.length) state.nextReceipt = 1;
    addLog(state, actor, 'TEST_DATA_REMOVED', `${testIds.size} test products and ${removedSales.length} sales removed`);
    return { ok: true };
  });
});

app.post('/api/restore', async (req, res) => {
  const actor = await requireAdmin(req, res);
  if (!actor) return;
  const backup = req.body;
  const arrays = ['users', 'products', 'batches', 'sales', 'log', 'suppliers'];
  if (!arrays.every(key => Array.isArray(backup[key])) || !backup.shop || !backup.users.some(user => user.role === 'ADMIN' && user.active)) {
    return error(res, 400, 'This is not an Alizay backup file.');
  }
  await transaction(req, res, state => {
    Object.assign(state, backup);
    addLog(state, actor, 'BACKUP_RESTORED', 'A backup replaced the current records');
    return { ok: true };
  });
});

app.get('/api/backup', async (req, res) => {
  const user = await requireAdmin(req, res);
  if (!user) return;
  res.json(await readState());
});

app.get('/', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.use((req, res) => {
  res.status(404).json({ error: 'Not found.' });
});

app.use((err, req, res, next) => {
  if (err instanceof SyntaxError) return error(res, 400, 'Invalid JSON.');
  if (err.invalidInput) return error(res, 400, err.message);
  console.error(err);
  error(res, 500, 'Unexpected server error.');
});

function readSqliteState() {
  if (!fs.existsSync(DATABASE_PATH)) return null;
  try {
    const sqlite = new DatabaseSync(DATABASE_PATH);
    const row = sqlite.prepare('SELECT value FROM app_state WHERE id = 1').get();
    sqlite.close();
    return row ? JSON.parse(row.value) : null;
  } catch (err) {
    console.error('Could not read the SQLite database for migration:', err);
    return null;
  }
}

async function initializeDatabase() {
  if (!DATABASE_URL) throw new Error('DATABASE_URL is required. Set it to your PostgreSQL connection URL.');
  if (IS_PRODUCTION && !process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required in production.');

  const client = await pool.connect();
  let broken;
  try {
    await client.query('BEGIN');
    // Only one server copy prepares the tables at a time.
    await client.query('SELECT pg_advisory_xact_lock(724501)');
    await client.query(`
      CREATE TABLE IF NOT EXISTS app_state (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        value JSONB NOT NULL,
        updated_at BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        expires_at BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS login_attempts (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        last_at BIGINT NOT NULL
      );
    `);
    const existing = await client.query('SELECT 1 FROM app_state WHERE id = 1');
    if (!existing.rowCount) {
      await client.query(
        'INSERT INTO app_state (id, value, updated_at) VALUES (1, $1::jsonb, $2)',
        [JSON.stringify(readSqliteState() || blank()), Date.now()]
      );
    }
    await client.query('DELETE FROM sessions WHERE expires_at <= $1', [Date.now()]);
    await client.query('DELETE FROM login_attempts WHERE last_at <= $1', [Date.now() - LOGIN_WINDOW_MS]);
    await client.query('COMMIT');
  } catch (err) {
    broken = err;
    throw err;
  } finally {
    client.release(broken);
  }
}

async function shutdown() {
  await pool?.end();
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Alizay Cold Store is running at http://localhost:${PORT}`);
      console.log('Database: PostgreSQL');
    });
  })
  .catch(err => {
    console.error('Database initialization failed:', err.message);
    process.exit(1);
  });
