-- ============================================================
-- Sample Data for Proxy Signature System
-- NOTE: Passwords are hashed with werkzeug pbkdf2:sha256
-- Plain-text passwords for testing:
--   alice@example.com  -> password: Alice@123
--   bob@example.com    -> password: Bob@123
-- ============================================================
USE proxy_signature_db;

-- Sample users (keys will be generated on first login via app)
INSERT INTO users (name, email, password_hash, role) VALUES
(
  'Alice Johnson',
  'alice@example.com',
  'pbkdf2:sha256:260000$XSa4XUqP5bvLTqaP$9b1e12b5c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0',
  'original_signer'
),
(
  'Bob Smith',
  'bob@example.com',
  'pbkdf2:sha256:260000$YTb5YVrQ6cwMUrBQ$8a0d01a4b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9',
  'proxy_signer'
);

-- NOTE: Run the application and register users through the UI
-- for proper RSA key generation and password hashing.
-- The above hashes are placeholders. Use the /register endpoint.
