const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL;
if (!connectionString) throw new Error('DATABASE_URL is required.');

const pool = new Pool({ connectionString });

async function migrate() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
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
      CREATE TABLE IF NOT EXISTS shop (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        name TEXT NOT NULL,
        address TEXT NOT NULL DEFAULT '',
        phone TEXT NOT NULL DEFAULT '',
        footer TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        role TEXT NOT NULL CHECK (role IN ('ADMIN', 'STAFF')),
        phone TEXT NOT NULL DEFAULT '',
        salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        active BOOLEAN NOT NULL DEFAULT TRUE
      );
      CREATE TABLE IF NOT EXISTS suppliers (
        name TEXT PRIMARY KEY
      );
      CREATE TABLE IF NOT EXISTS products (
        id TEXT PRIMARY KEY,
        sku TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        selling_price BIGINT NOT NULL,
        unit_price BIGINT NOT NULL DEFAULT 0,
        box_price BIGINT NOT NULL DEFAULT 0,
        box_weight BIGINT NOT NULL DEFAULT 0,
        brand TEXT NOT NULL DEFAULT '',
        sample BOOLEAN NOT NULL DEFAULT FALSE
      );
      CREATE TABLE IF NOT EXISTS batches (
        id TEXT PRIMARY KEY,
        code TEXT NOT NULL UNIQUE,
        product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
        supplier TEXT,
        received DATE NOT NULL,
        expiry DATE NOT NULL,
        quantity BIGINT NOT NULL,
        remaining BIGINT NOT NULL,
        cost BIGINT NOT NULL,
        invoice_number TEXT NOT NULL DEFAULT '',
        unit_count BIGINT NOT NULL DEFAULT 0,
        units_remaining BIGINT NOT NULL DEFAULT 0,
        box_weight BIGINT NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS sales (
        id TEXT PRIMARY KEY,
        receipt_no TEXT NOT NULL UNIQUE,
        sold_at BIGINT NOT NULL,
        cashier TEXT NOT NULL,
        customer TEXT NOT NULL,
        payment TEXT NOT NULL,
        total BIGINT NOT NULL,
        amount_paid BIGINT NOT NULL,
        cost BIGINT NOT NULL,
        voided BOOLEAN NOT NULL DEFAULT FALSE
      );
      CREATE TABLE IF NOT EXISTS sale_items (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        sale_id TEXT NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
        product_id TEXT NOT NULL REFERENCES products(id),
        name TEXT NOT NULL,
        quantity_text TEXT,
        grams BIGINT NOT NULL,
        box_weight BIGINT NOT NULL DEFAULT 0,
        price BIGINT NOT NULL,
        amount BIGINT NOT NULL,
        allocations JSONB NOT NULL DEFAULT '[]'::jsonb
      );
      CREATE TABLE IF NOT EXISTS activity_log (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        occurred_at BIGINT NOT NULL,
        staff TEXT NOT NULL,
        type TEXT NOT NULL,
        details TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_batches_product ON batches(product_id);
      CREATE INDEX IF NOT EXISTS idx_batches_expiry ON batches(expiry);
      CREATE INDEX IF NOT EXISTS idx_sales_sold_at ON sales(sold_at);
      CREATE INDEX IF NOT EXISTS idx_sale_items_sale ON sale_items(sale_id);
    `);
    await client.query('ALTER TABLE batches ADD COLUMN IF NOT EXISTS invoice_number TEXT NOT NULL DEFAULT \'\'');
    await client.query('ALTER TABLE batches ADD COLUMN IF NOT EXISTS unit_count BIGINT NOT NULL DEFAULT 0');
    await client.query('ALTER TABLE batches ADD COLUMN IF NOT EXISTS units_remaining BIGINT NOT NULL DEFAULT 0');
    await client.query('ALTER TABLE products ADD COLUMN IF NOT EXISTS unit_price BIGINT NOT NULL DEFAULT 0');
    await client.query('ALTER TABLE products ADD COLUMN IF NOT EXISTS box_price BIGINT NOT NULL DEFAULT 0');
    await client.query('ALTER TABLE products ADD COLUMN IF NOT EXISTS brand TEXT NOT NULL DEFAULT \'\'');

    const stateRow = await client.query('SELECT value FROM app_state WHERE id = 1');
    if (!stateRow.rowCount) throw new Error('No app_state row found to migrate.');
    const state = stateRow.rows[0].value;

    await client.query('TRUNCATE sale_items, sales, batches, products, suppliers, users, shop, activity_log RESTART IDENTITY CASCADE');

    const shop = state.shop || {};
    await client.query(
      'INSERT INTO shop (id, name, address, phone, footer) VALUES (1, $1, $2, $3, $4)',
      [shop.name || 'ALIZAY COLD STORE', shop.address || '', shop.phone || '', shop.footer || '']
    );

    for (const user of state.users || []) {
      await client.query(
        `INSERT INTO users (id, name, username, role, phone, salt, password_hash, active)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [user.id, user.name, user.username, user.role, user.phone || '', user.salt || '', user.hash || '', user.active !== false]
      );
    }

    for (const supplier of state.suppliers || []) {
      await client.query('INSERT INTO suppliers (name) VALUES ($1)', [supplier]);
    }

    for (const product of state.products || []) {
      await client.query(
        `INSERT INTO products (id, sku, name, category, selling_price, unit_price, box_price, box_weight, brand, sample)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [product.id, product.sku, product.name, product.category, product.price || 0, product.unitPrice || 0, product.boxPrice || 0, product.box || 0, product.brand || '', Boolean(product.sample)]
      );
    }

    for (const batch of state.batches || []) {
      await client.query(
        `INSERT INTO batches (id, code, product_id, supplier, received, expiry, quantity, remaining, cost, invoice_number, unit_count, units_remaining, box_weight)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
        [batch.id, batch.code, batch.product, batch.supplier || null, batch.received, batch.expiry, batch.qty || 0, batch.left || 0, batch.cost || 0, batch.invoice || '', batch.unitCount || 0, batch.unitLeft || 0, batch.box || 0]
      );
    }

    for (const sale of state.sales || []) {
      await client.query(
        `INSERT INTO sales (id, receipt_no, sold_at, cashier, customer, payment, total, amount_paid, cost, voided)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [sale.id, sale.no, sale.at, sale.cashier, sale.customer, sale.payment || 'Cash', sale.total || 0, sale.paid || 0, sale.cost || 0, Boolean(sale.voided)]
      );
      for (const item of sale.items || []) {
        await client.query(
          `INSERT INTO sale_items (sale_id, product_id, name, quantity_text, grams, box_weight, price, amount, allocations)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
          [sale.id, item.product, item.name || '', item.qtyText || null, item.grams || 0, item.box || 0, item.price || 0, item.amount || 0, JSON.stringify(item.from || [])]
        );
      }
    }

    for (const entry of state.log || []) {
      await client.query(
        'INSERT INTO activity_log (occurred_at, staff, type, details) VALUES ($1, $2, $3, $4)',
        [entry.at, entry.staff || 'System', entry.type, entry.details || '']
      );
    }

    await client.query('COMMIT');
    console.log(`Migrated ${state.users?.length || 0} users, ${state.products?.length || 0} products, ${state.batches?.length || 0} batches, and ${state.sales?.length || 0} sales.`);
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

migrate().catch(error => {
  console.error(error.message);
  process.exit(1);
});
