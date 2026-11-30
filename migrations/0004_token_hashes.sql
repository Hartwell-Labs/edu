-- Anvil — szyfrowane skroty tokenow sesji i weryfikacji e-mail.
-- Worker zapisuje te kolumny od wprowadzenia dual-write, ale zadna migracja
-- ich nie dodawala, przez co rejestracja konczyla sie bledem D1.

ALTER TABLE sessions ADD COLUMN token_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_hash ON sessions(token_hash)
  WHERE token_hash IS NOT NULL;

ALTER TABLE users ADD COLUMN verify_token_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_verify_hash ON users(verify_token_hash)
  WHERE verify_token_hash IS NOT NULL;
