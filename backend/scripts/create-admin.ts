import "dotenv/config";
import bcrypt from "bcryptjs";
import pg from "pg";

const email = process.env.ADMIN_EMAIL?.trim();
const password = process.env.ADMIN_PASSWORD;
const connectionString = process.env.DATABASE_URL;

if (!email || !password || !connectionString) {
  throw new Error("Set ADMIN_EMAIL, ADMIN_PASSWORD, and DATABASE_URL before creating the administrator");
}
if (password.length < 14) {
  throw new Error("ADMIN_PASSWORD must be at least 14 characters");
}

const pool = new pg.Pool({ connectionString });
try {
  const passwordHash = await bcrypt.hash(password, 12);
  const result = await pool.query(
    `INSERT INTO users (email, password_hash, role)
     VALUES (lower($1), $2, 'super_admin')
     ON CONFLICT (email) DO NOTHING
     RETURNING id`,
    [email, passwordHash],
  );
  if (result.rowCount !== 1) {
    throw new Error("An account already exists for this email; use a different email for the initial administrator");
  }
  console.log(`Administrator account is ready for ${email}`);
} finally {
  await pool.end();
}
