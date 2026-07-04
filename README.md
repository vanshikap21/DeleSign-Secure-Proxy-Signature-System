# 🔐 Proxy Signature Based Secure Document Authorization System

A full-stack web application implementing **Proxy Signatures using RSA Cryptography**, built as a college capstone/internship project.

---

## 📖 What is a Proxy Signature?

A **Proxy Signature** allows an **Original Signer** to delegate their signing authority to a **Proxy Signer**. The proxy can then create digital signatures on behalf of the original signer, and any third party can verify:

1. The document hasn't been tampered with
2. The delegation warrant is authentic (signed by the Original Signer)
3. The proxy's signature is cryptographically valid
4. The delegation hasn't been revoked

---

## 🏗️ Technology Stack

| Layer       | Technology                        |
|-------------|-----------------------------------|
| Frontend    | HTML5, CSS3, Vanilla JavaScript   |
| Backend     | Python 3, Flask                   |
| Database    | MySQL                             |
| Cryptography| RSA-2048, SHA-256 (pycryptodome)  |

---

## 📁 Project Structure

```
ProxySignatureSystem/
├── frontend/
│   ├── index.html          # Landing page
│   ├── login.html          # Login page
│   ├── register.html       # Registration with role selection
│   ├── dashboard.html      # User dashboard with stats
│   ├── delegation.html     # Create/view/revoke delegations
│   ├── upload.html         # Upload documents
│   ├── sign.html           # Sign documents (proxy signer)
│   ├── verify.html         # Verify signatures (public)
│   ├── css/
│   │   └── style.css       # Complete responsive stylesheet
│   └── js/
│       └── utils.js        # Shared JS utilities
├── backend/
│   ├── app.py              # Flask entry point
│   ├── auth.py             # Registration, login, key generation
│   ├── database.py         # MySQL connection manager
│   ├── delegation.py       # Warrant creation, revocation
│   ├── signature.py        # Document upload & proxy signing
│   └── verification.py     # Public signature verification
├── uploads/                # Uploaded documents (git-ignored)
├── keys/                   # RSA private keys (git-ignored)
├── sql/
│   ├── schema.sql          # Database + table creation
│   └── sample_data.sql     # Sample user data
├── .env                    # Configuration (edit this!)
├── requirements.txt        # Python dependencies
└── README.md
```

---

## ⚙️ Setup Instructions

### 1. Prerequisites

- Python 3.8+
- MySQL Server running locally
- pip

### 2. Clone / Download the Project

```bash
cd ProxySignatureSystem
```

### 3. Configure the Database

Edit the `.env` file:

```env
DB_HOST=localhost
DB_PORT=3306
DB_USER=root
DB_PASSWORD=your_mysql_password
DB_NAME=proxy_signature_db
SECRET_KEY=change_this_to_something_random
```

### 4. Create the Database

Log into MySQL and run the schema:

```bash
mysql -u root -p < sql/schema.sql
```

Or manually:

```sql
CREATE DATABASE proxy_signature_db;
-- Then run the contents of sql/schema.sql
```

### 5. Install Python Dependencies

```bash
cd backend
pip install -r ../requirements.txt
```

### 6. Run the Application

```bash
cd backend
python app.py
```

The server will start at **http://localhost:5000**

---

## 🚀 Using the Application

### Step 1: Register Users

1. Open http://localhost:5000
2. Register an **Original Signer** (e.g., alice@example.com)
3. Register a **Proxy Signer** (e.g., bob@example.com)
4. RSA-2048 keys are automatically generated for each user

### Step 2: Create a Delegation (Original Signer)

1. Log in as the Original Signer
2. Go to **Delegations** → **Create New Delegation**
3. Select the Proxy Signer, set dates, and describe permissions
4. Click **Create & Sign Delegation** — the warrant is signed with your RSA private key

### Step 3: Upload a Document (Any user)

1. Go to **Upload Document**
2. Upload a PDF, DOCX, or TXT file
3. The SHA-256 hash is computed and stored

### Step 4: Sign the Document (Proxy Signer)

1. Log in as the Proxy Signer
2. Go to **Sign Document**
3. Select the document and your active delegation
4. Click **Sign Document** — a proxy signature is created
5. Copy the signature hex using the **Copy Signature** button

### Step 5: Verify the Signature (Anyone)

1. Go to **Verify Signature** (no login needed)
2. Upload the original document
3. Paste the hex signature
4. Click **Verify Signature**
5. See VALID/INVALID with full details

---

## 🔐 Cryptographic Design

### Key Generation (Registration)
```
RSA.generate(2048) → (public_key_PEM, private_key_PEM)
Public key  → stored in MySQL users table
Private key → saved to keys/<user_id>_private.pem
```

### Delegation Warrant Signing
```
warrant = JSON { original_signer_id, proxy_signer_id, dates, permission }
warrant_signature = RSA_Sign(original_signer_private_key, SHA256(warrant_JSON))
```

### Proxy Signature Creation
```
doc_hash    = SHA256(document_bytes)
combined    = SHA256(doc_hash_bytes + warrant_JSON_bytes)
proxy_sig   = RSA_Sign(proxy_private_key, SHA256(combined))
```

### Verification Chain
```
1. Recompute SHA256(document) == stored_hash           → integrity
2. RSA_Verify(original_pub_key, warrant, warrant_sig)  → warrant authentic
3. RSA_Verify(proxy_pub_key, combined, proxy_sig)      → proxy valid
4. delegation.status != REVOKED                        → not revoked
```

---

## 🗄️ Database Schema

### users
| Column           | Type         | Description                    |
|------------------|--------------|--------------------------------|
| id               | INT PK       | Auto-increment                 |
| name             | VARCHAR(100) | Full name                      |
| email            | VARCHAR(150) | Unique email                   |
| password_hash    | VARCHAR(255) | PBKDF2-SHA256 hash             |
| role             | ENUM         | original_signer / proxy_signer |
| public_key       | TEXT         | RSA public key (PEM)           |
| private_key_path | VARCHAR(255) | Path to private key file       |
| created_at       | DATETIME     | Registration timestamp         |

### delegations
| Column             | Type    | Description                     |
|--------------------|---------|---------------------------------|
| id                 | INT PK  | Auto-increment                  |
| original_signer_id | INT FK  | References users.id             |
| proxy_signer_id    | INT FK  | References users.id             |
| start_date         | DATE    | Delegation start                |
| end_date           | DATE    | Delegation end                  |
| permission         | TEXT    | What proxy is allowed to sign   |
| status             | ENUM    | ACTIVE / REVOKED / EXPIRED      |
| warrant_data       | TEXT    | JSON of the warrant             |
| warrant_signature  | TEXT    | RSA signature of the warrant    |

### documents
| Column      | Type         | Description             |
|-------------|--------------|-------------------------|
| id          | INT PK       | Auto-increment          |
| filename    | VARCHAR(255) | Stored filename         |
| filepath    | VARCHAR(500) | Absolute path on disk   |
| uploaded_by | INT FK       | References users.id     |
| file_hash   | VARCHAR(64)  | SHA-256 hex hash        |
| uploaded_at | DATETIME     | Upload timestamp        |

### signatures
| Column         | Type | Description                  |
|----------------|------|------------------------------|
| id             | INT PK | Auto-increment             |
| document_id    | INT FK | References documents.id    |
| delegation_id  | INT FK | References delegations.id  |
| signature_data | TEXT   | RSA proxy signature (hex)  |
| signed_at      | DATETIME | Signing timestamp        |

---

## 📡 API Endpoints

| Method | Endpoint                          | Auth     | Description                    |
|--------|-----------------------------------|----------|--------------------------------|
| POST   | /api/register                     | None     | Register new user              |
| POST   | /api/login                        | None     | Login                          |
| POST   | /api/logout                       | Session  | Logout                         |
| GET    | /api/me                           | Session  | Current user info              |
| POST   | /api/delegations                  | OS only  | Create delegation              |
| GET    | /api/delegations                  | Session  | List delegations               |
| POST   | /api/delegations/:id/revoke       | OS only  | Revoke delegation              |
| GET    | /api/proxy-signers                | Session  | List proxy signers             |
| POST   | /api/documents/upload             | Session  | Upload document                |
| GET    | /api/documents                    | Session  | List documents                 |
| POST   | /api/documents/:id/sign           | PS only  | Sign document                  |
| GET    | /api/signatures                   | Session  | List signatures                |
| GET    | /api/signatures/download/:id      | Session  | Get full signature hex         |
| POST   | /api/verify                       | None     | Verify document signature      |

(OS = Original Signer only, PS = Proxy Signer only)

---

## 🔒 Security Notes

- Passwords are hashed using **PBKDF2-SHA256** (werkzeug)
- Private keys are **never stored in the database**
- Uploaded files are renamed with timestamps to prevent conflicts
- The `.env` file and `keys/` folder should be added to `.gitignore`
- For production, use HTTPS and a proper session backend (Redis)

---

## 📝 Interview Talking Points

1. **Why RSA?** Asymmetric cryptography allows public key sharing for verification without exposing the private key.
2. **Why hash the document?** SHA-256 produces a fixed-size fingerprint; signing the hash is efficient and any change invalidates it.
3. **How is the proxy signature bound to the warrant?** By hashing `doc_hash + warrant_data` together, a proxy cannot reuse a signature with a different warrant.
4. **What happens on revocation?** The delegation status is set to REVOKED in the DB; all future verifications will flag it as invalid.
5. **Why is the warrant itself signed?** To prevent the proxy from forging a warrant with extended permissions.
