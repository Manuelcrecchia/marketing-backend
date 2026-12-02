import 'dotenv/config';
import mysql from 'mysql2/promise';
import { fileURLToPath } from 'node:url';
const name = process.env.DB_NAME || 'marketing_local';
if (!/^[a-zA-Z0-9_]+$/.test(name)) throw new Error('Nome database non valido');
const config = {host: process.env.DB_HOST, port: Number(process.env.DB_PORT || 3307), user: process.env.DB_USER, password: process.env.DB_PASSWORD, dateStrings: true, decimalNumbers: true};
export let pool;
export async function initDatabase() {
 const connection = await mysql.createConnection(config);
 try { await connection.query(`CREATE DATABASE IF NOT EXISTS \`${name}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`); } finally { await connection.end(); }
 pool = mysql.createPool({...config, database: name, connectionLimit: 10});
 const migrations = [
 `CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(100) PRIMARY KEY, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
 `CREATE TABLE IF NOT EXISTS owners (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) NOT NULL, agency VARCHAR(150) NOT NULL, email VARCHAR(254) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, privacy_version VARCHAR(50), privacy_accepted_at DATETIME, primary_color CHAR(7) NOT NULL DEFAULT '#f97316', accent_color CHAR(7) NOT NULL DEFAULT '#38bdf8', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
 `CREATE TABLE IF NOT EXISTS sessions (token_hash CHAR(64) PRIMARY KEY, owner_id INT UNSIGNED NOT NULL, expires_at DATETIME NOT NULL, FOREIGN KEY(owner_id) REFERENCES owners(id) ON DELETE CASCADE)`,
 `CREATE TABLE IF NOT EXISTS clients (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, owner_id INT UNSIGNED NOT NULL, name VARCHAR(150) NOT NULL, sector VARCHAR(100) NOT NULL DEFAULT '', contact_name VARCHAR(150) NOT NULL DEFAULT '', email VARCHAR(254) NOT NULL DEFAULT '', phone VARCHAR(50) NOT NULL DEFAULT '', address VARCHAR(300) NOT NULL DEFAULT '', vat_number VARCHAR(40) NOT NULL DEFAULT '', instagram VARCHAR(200) NOT NULL DEFAULT '', website VARCHAR(300) NOT NULL DEFAULT '', monthly_fee DECIMAL(10,2) NOT NULL DEFAULT 0, shootings_per_month INT UNSIGNED NOT NULL DEFAULT 0, reels_per_month INT UNSIGNED NOT NULL DEFAULT 0, posts_per_month INT UNSIGNED NOT NULL DEFAULT 0, stories_per_month INT UNSIGNED NOT NULL DEFAULT 0, payment_day TINYINT UNSIGNED NOT NULL DEFAULT 1, start_date DATE NOT NULL, end_date DATE, color CHAR(7) NOT NULL DEFAULT '#2563eb', notes TEXT, logo_file VARCHAR(100), archived BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(owner_id) REFERENCES owners(id) ON DELETE CASCADE)`,
 `CREATE TABLE IF NOT EXISTS editorial (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, client_id INT UNSIGNED NOT NULL, scheduled_date DATE NOT NULL, title VARCHAR(250) NOT NULL DEFAULT '', content_type VARCHAR(20) NOT NULL DEFAULT 'reel', pos BOOLEAN NOT NULL DEFAULT FALSE, vis BOOLEAN NOT NULL DEFAULT FALSE, cop BOOLEAN NOT NULL DEFAULT FALSE, app BOOLEAN NOT NULL DEFAULT FALSE, pub BOOLEAN NOT NULL DEFAULT FALSE, notes TEXT, UNIQUE KEY client_day(client_id, scheduled_date), FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE)`,
 `CREATE TABLE IF NOT EXISTS events (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, client_id INT UNSIGNED NOT NULL, kind ENUM('shooting','payment') NOT NULL, title VARCHAR(200) NOT NULL, event_date DATE NOT NULL, event_time TIME, duration_minutes INT UNSIGNED NOT NULL DEFAULT 60, location VARCHAR(300) NOT NULL DEFAULT '', amount DECIMAL(10,2) NOT NULL DEFAULT 0, status ENUM('planned','done','cancelled','pending','paid') NOT NULL, notes TEXT, generated_month CHAR(7), UNIQUE KEY monthly_payment(client_id, kind, generated_month), FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE)`
 ];
 for (const statement of migrations) await pool.query(statement);
 await pool.query('INSERT IGNORE INTO schema_migrations (version) VALUES (?)',['002_marketing_workspace']);
 const [themeMigration] = await pool.query("SELECT version FROM schema_migrations WHERE version='003_brand_defaults'");
 if (!themeMigration.length) {
  await pool.query("ALTER TABLE owners ALTER COLUMN primary_color SET DEFAULT '#f97316', ALTER COLUMN accent_color SET DEFAULT '#38bdf8'");
  await pool.query("INSERT IGNORE INTO schema_migrations (version) VALUES ('003_brand_defaults')");
 }
 const [socialMigration] = await pool.query("SELECT version FROM schema_migrations WHERE version='004_client_socials'");
 if (!socialMigration.length) {
  const [columns] = await pool.query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME='clients'", [name]);
  const existing = new Set(columns.map(column => column.COLUMN_NAME));
  if (!existing.has('tiktok')) await pool.query("ALTER TABLE clients ADD COLUMN tiktok VARCHAR(200) NOT NULL DEFAULT '' AFTER instagram");
  if (!existing.has('facebook')) await pool.query("ALTER TABLE clients ADD COLUMN facebook VARCHAR(300) NOT NULL DEFAULT '' AFTER tiktok");
  await pool.query("INSERT IGNORE INTO schema_migrations (version) VALUES ('004_client_socials')");
 }
 const [accessMigration] = await pool.query("SELECT version FROM schema_migrations WHERE version='005_account_access'");
 if (!accessMigration.length) {
  const [columns] = await pool.query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME='owners'", [name]);
  const existing = new Set(columns.map(column => column.COLUMN_NAME));
  const additions = {
   role: "ENUM('platform_admin','owner','employee') NOT NULL DEFAULT 'owner'",
   tenant_owner_id: 'INT UNSIGNED NULL',
   permissions_json: 'JSON NULL',
   enabled: 'BOOLEAN NOT NULL DEFAULT TRUE',
   must_change_password: 'BOOLEAN NOT NULL DEFAULT FALSE',
   logo_size: 'SMALLINT UNSIGNED NOT NULL DEFAULT 112'
  };
  for (const [column, definition] of Object.entries(additions)) if (!existing.has(column)) await pool.query('ALTER TABLE owners ADD COLUMN '+column+' '+definition);
  await pool.query("INSERT IGNORE INTO schema_migrations (version) VALUES ('005_account_access')");
 }
 const [driveMigration]=await pool.query("SELECT version FROM schema_migrations WHERE version='006_client_drive'");
 if(!driveMigration.length){
  const [columns]=await pool.query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME='clients' AND COLUMN_NAME='drive_url'",[name]);
  if(!columns.length)await pool.query("ALTER TABLE clients ADD COLUMN drive_url VARCHAR(2048) NOT NULL DEFAULT '' AFTER website");
  await pool.query("INSERT IGNORE INTO schema_migrations (version) VALUES ('006_client_drive')");
 }
 await pool.query('DELETE FROM sessions WHERE expires_at < NOW()');
 console.log('Database pronto: '+name);
}
if (process.argv[1]===fileURLToPath(import.meta.url)) initDatabase().then(()=>pool.end()).catch(e=>{console.error(e.message);process.exitCode=1;});
