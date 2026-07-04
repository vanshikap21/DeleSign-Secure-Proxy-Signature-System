"""
auth.py
-------
Handles user registration, login, and session management.

Proxy Signature Concept Note:
  Every user gets an RSA key-pair on registration.
  - Public key  → stored in the database (shareable)
  - Private key → saved to /keys/<user_id>_private.pem (secret, never leaves server)
"""

import os
import json
from flask import Blueprint, request, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from Crypto.PublicKey import RSA

from database import get_db_connection

auth_bp = Blueprint('auth', __name__)

KEYS_FOLDER = os.path.join(os.path.dirname(__file__), '..', 'keys')
os.makedirs(KEYS_FOLDER, exist_ok=True)


# ── Helper Functions ─────────────────────────────────────────────────────────

def generate_rsa_keypair(user_id: int):
    """
    Generates a 2048-bit RSA key-pair for the given user.
    Saves the private key to disk and returns (public_pem, private_key_path).
    """
    key = RSA.generate(2048)

    # Public key in PEM format (safe to store in DB)
    public_pem = key.publickey().export_key('PEM').decode('utf-8')

    # Private key saved to local file (never stored in DB)
    private_key_path = os.path.join(KEYS_FOLDER, f"{user_id}_private.pem")
    with open(private_key_path, 'wb') as f:
        f.write(key.export_key('PEM'))

    return public_pem, private_key_path


def load_private_key(user_id: int):
    """Loads and returns the RSA private key object for a user."""
    key_path = os.path.join(KEYS_FOLDER, f"{user_id}_private.pem")
    if not os.path.exists(key_path):
        return None
    with open(key_path, 'rb') as f:
        return RSA.import_key(f.read())


def load_public_key_from_db(user_id: int):
    """Loads and returns the RSA public key object for a user from the DB."""
    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT public_key FROM users WHERE id = %s", (user_id,))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    if row and row['public_key']:
        return RSA.import_key(row['public_key'])
    return None


# ── Routes ────────────────────────────────────────────────────────────────────

@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Registers a new user.
    Steps:
      1. Validate input
      2. Hash password
      3. Insert user into DB
      4. Generate RSA key-pair
      5. Update user record with public key & private key path
    """
    data     = request.get_json()
    name     = data.get('name',     '').strip()
    email    = data.get('email',    '').strip().lower()
    password = data.get('password', '').strip()
    role     = data.get('role',     '').strip()

    if not all([name, email, password, role]):
        return jsonify({'error': 'All fields are required.'}), 400

    if role not in ('original_signer', 'proxy_signer'):
        return jsonify({'error': 'Invalid role selected.'}), 400

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Check for duplicate email
    cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
    if cursor.fetchone():
        cursor.close()
        conn.close()
        return jsonify({'error': 'Email already registered.'}), 409

    # Hash password using PBKDF2-SHA256
    pwd_hash = generate_password_hash(password, method='pbkdf2:sha256')

    # Insert user (keys generated after we know the user id)
    cursor.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (%s, %s, %s, %s)",
        (name, email, pwd_hash, role)
    )
    user_id = cursor.lastrowid

    # Generate RSA key-pair for the new user
    public_pem, private_key_path = generate_rsa_keypair(user_id)

    # Store public key and private-key file path in DB
    cursor.execute(
        "UPDATE users SET public_key = %s, private_key_path = %s WHERE id = %s",
        (public_pem, private_key_path, user_id)
    )

    cursor.close()
    conn.close()

    return jsonify({'message': 'Registration successful! Please log in.'}), 201


@auth_bp.route('/login', methods=['POST'])
def login():
    """Authenticates the user and stores user info in the server-side session."""
    data     = request.get_json()
    email    = data.get('email',    '').strip().lower()
    password = data.get('password', '').strip()

    if not email or not password:
        return jsonify({'error': 'Email and password required.'}), 400

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': 'Invalid email or password.'}), 401

    # Store user data in session
    session['user_id']   = user['id']
    session['user_name'] = user['name']
    session['user_role'] = user['role']

    return jsonify({
        'message': 'Login successful.',
        'user': {
            'id':   user['id'],
            'name': user['name'],
            'role': user['role']
        }
    }), 200


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Clears the user session."""
    session.clear()
    return jsonify({'message': 'Logged out successfully.'}), 200


@auth_bp.route('/me', methods=['GET'])
def me():
    """Returns the currently logged-in user's info."""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated.'}), 401
    return jsonify({
        'id':   session['user_id'],
        'name': session['user_name'],
        'role': session['user_role']
    }), 200
