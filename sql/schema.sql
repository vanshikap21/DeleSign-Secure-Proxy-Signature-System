-- ============================================================
-- Proxy Signature Based Secure Document Authorization System
-- Database Schema
-- ============================================================

-- Create and use the database
CREATE DATABASE IF NOT EXISTS proxy_signature_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE proxy_signature_db;

-- ============================================================
-- USERS TABLE
-- Stores all registered users (Original Signers & Proxy Signers)
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(100)  NOT NULL,
    email           VARCHAR(150)  NOT NULL UNIQUE,
    password_hash   VARCHAR(255)  NOT NULL,
    role            ENUM('original_signer', 'proxy_signer') NOT NULL,
    public_key      TEXT,                        -- RSA Public Key (PEM format)
    private_key_path VARCHAR(255),               -- Path to local private key file
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- DELEGATIONS TABLE
-- Original Signer delegates signing authority to Proxy Signer
-- ============================================================
CREATE TABLE IF NOT EXISTS delegations (
    id                  INT AUTO_INCREMENT PRIMARY KEY,
    original_signer_id  INT          NOT NULL,
    proxy_signer_id     INT          NOT NULL,
    start_date          DATE         NOT NULL,
    end_date            DATE         NOT NULL,
    permission          TEXT         NOT NULL,   -- Description of what proxy can sign
    status              ENUM('ACTIVE','REVOKED','EXPIRED') DEFAULT 'ACTIVE',
    warrant_data        TEXT,                    -- JSON of the delegation warrant
    warrant_signature   TEXT,                    -- RSA signature of the warrant (hex)
    created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (original_signer_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (proxy_signer_id)    REFERENCES users(id) ON DELETE CASCADE
);

-- ============================================================
-- DOCUMENTS TABLE
-- Uploaded documents awaiting or having been signed
-- ============================================================
CREATE TABLE IF NOT EXISTS documents (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    filename        VARCHAR(255) NOT NULL,
    filepath        VARCHAR(500) NOT NULL,
    uploaded_by     INT NOT NULL,
    file_hash       VARCHAR(64),                 -- SHA-256 hash of file contents
    uploaded_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE CASCADE
);

-- ============================================================
-- SIGNATURES TABLE
-- Proxy signatures applied to documents
-- ============================================================
CREATE TABLE IF NOT EXISTS signatures (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    document_id     INT  NOT NULL,
    delegation_id   INT  NOT NULL,
    signature_data  TEXT NOT NULL,               -- RSA proxy signature (hex)
    signed_at       DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (document_id)   REFERENCES documents(id)   ON DELETE CASCADE,
    FOREIGN KEY (delegation_id) REFERENCES delegations(id) ON DELETE CASCADE
);
