import "dotenv/config";
import bcrypt from "bcryptjs";
import pg from "pg";

const email = process.env.ADMIN_EMAIL?.trim();
const password = process.env.ADMIN_PASSWORD;
const connectionString = process.env.DATABASE_URL;

if (!email || !password || !connectionString) {
  throw new Error("Set ADMIN_EMAIL, ADMIN_PASSWORD, and DATABASE_URL before resetting the administrator");
}
if (password.length < 14) {
  throw new Error("ADMIN_PASSWORD must be at least 14 characters");
}

const pool = new pg.Pool({ connectionString });
try {
  const passwordHash = await bcrypt.hash(password, 12);
  const result = await pool.query(
    `UPDATE users
     SET password_hash = $2, must_change_password = false, updated_at = now()
     WHERE lower(email) = lower($1)
       AND role = 'super_admin'
       AND is_active = true
     RETURNING email`,
    [email, passwordHash],
  );
  if (result.rowCount !== 1) {
    throw new Error("No active super-admin account was found for ADMIN_EMAIL");
  }
  console.log(`Administrator password updated for ${result.rows[0].email}`);
} finally {
  await pool.end();
}
