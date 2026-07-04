"""
delegation.py
-------------
Manages delegation warrants between Original Signers and Proxy Signers.

Proxy Signature Concept:
  A Delegation Warrant is a signed document that authorises a Proxy Signer
  to sign on behalf of the Original Signer. The warrant itself is signed
  with the Original Signer's RSA private key, so the proxy cannot forge or
  alter it.

  Warrant structure (JSON):
    {
      "original_signer_id": <int>,
      "proxy_signer_id":    <int>,
      "start_date":         "YYYY-MM-DD",
      "end_date":           "YYYY-MM-DD",
      "permission":         "<text>",
      "created_at":         "<ISO timestamp>"
    }
"""

import json
import hashlib
from datetime import datetime, date
from flask import Blueprint, request, session, jsonify
from Crypto.Signature import pkcs1_15
from Crypto.Hash     import SHA256

from database import get_db_connection
from auth     import load_private_key, load_public_key_from_db

delegation_bp = Blueprint('delegation', __name__)


# ── Helpers ───────────────────────────────────────────────────────────────────

def sign_warrant(warrant_dict: dict, signer_user_id: int) -> str:
    """
    Signs the warrant JSON with the Original Signer's RSA private key.
    Returns the hex-encoded signature string.
    """
    private_key = load_private_key(signer_user_id)
    if not private_key:
        raise FileNotFoundError("Private key not found for user.")

    warrant_bytes = json.dumps(warrant_dict, sort_keys=True).encode('utf-8')
    h   = SHA256.new(warrant_bytes)
    sig = pkcs1_15.new(private_key).sign(h)
    return sig.hex()


def verify_warrant_signature(warrant_dict: dict,
                              signature_hex: str,
                              original_signer_id: int) -> bool:
    """
    Verifies the warrant's RSA signature using the Original Signer's public key.
    Returns True if valid, False otherwise.
    """
    try:
        public_key    = load_public_key_from_db(original_signer_id)
        warrant_bytes = json.dumps(warrant_dict, sort_keys=True).encode('utf-8')
        h             = SHA256.new(warrant_bytes)
        pkcs1_15.new(public_key).verify(h, bytes.fromhex(signature_hex))
        return True
    except (ValueError, TypeError):
        return False


# ── Routes ────────────────────────────────────────────────────────────────────

@delegation_bp.route('/delegations', methods=['POST'])
def create_delegation():
    """
    Original Signer creates a new delegation warrant.
    The warrant is signed with the Original Signer's private key.
    """
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401
    if session['user_role'] != 'original_signer':
        return jsonify({'error': 'Only Original Signers can create delegations.'}), 403

    data           = request.get_json()
    proxy_id       = data.get('proxy_signer_id')
    start_date     = data.get('start_date')
    end_date       = data.get('end_date')
    permission     = data.get('permission', '').strip()
    original_id    = session['user_id']

    if not all([proxy_id, start_date, end_date, permission]):
        return jsonify({'error': 'All fields are required.'}), 400

    # Verify proxy user exists and has the correct role
    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, role FROM users WHERE id = %s", (proxy_id,))
    proxy  = cursor.fetchone()
    if not proxy or proxy['role'] != 'proxy_signer':
        cursor.close()
        conn.close()
        return jsonify({'error': 'Invalid proxy signer selected.'}), 400

    # Build the warrant (canonical JSON)
    warrant = {
        "original_signer_id": original_id,
        "proxy_signer_id":    int(proxy_id),
        "start_date":         start_date,
        "end_date":           end_date,
        "permission":         permission,
        "created_at":         datetime.utcnow().isoformat()
    }

    # Digitally sign the warrant with Original Signer's private key
    try:
        warrant_signature = sign_warrant(warrant, original_id)
    except FileNotFoundError:
        cursor.close()
        conn.close()
        return jsonify({'error': 'Private key not found. Please re-register.'}), 500

    # Persist to database
    warrant_json = json.dumps(warrant, sort_keys=True)
    cursor.execute(
        """INSERT INTO delegations
           (original_signer_id, proxy_signer_id, start_date, end_date,
            permission, status, warrant_data, warrant_signature)
           VALUES (%s, %s, %s, %s, %s, 'ACTIVE', %s, %s)""",
        (original_id, proxy_id, start_date, end_date,
         permission, warrant_json, warrant_signature)
    )
    delegation_id = cursor.lastrowid
    cursor.close()
    conn.close()

    return jsonify({'message': 'Delegation created successfully.',
                    'delegation_id': delegation_id}), 201


@delegation_bp.route('/delegations', methods=['GET'])
def list_delegations():
    """
    Returns delegations relevant to the logged-in user:
    - Original Signer: delegations they created
    - Proxy Signer:    delegations assigned to them
    """
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    user_id = session['user_id']
    role    = session['user_role']
    conn    = get_db_connection()
    cursor  = conn.cursor(dictionary=True)

    if role == 'original_signer':
        cursor.execute(
            """SELECT d.*, u.name AS proxy_name, u.email AS proxy_email
               FROM delegations d
               JOIN users u ON u.id = d.proxy_signer_id
               WHERE d.original_signer_id = %s
               ORDER BY d.created_at DESC""",
            (user_id,)
        )
    else:
        cursor.execute(
            """SELECT d.*, u.name AS original_name, u.email AS original_email
               FROM delegations d
               JOIN users u ON u.id = d.original_signer_id
               WHERE d.proxy_signer_id = %s
               ORDER BY d.created_at DESC""",
            (user_id,)
        )

    rows = cursor.fetchall()
    # Convert date objects to strings for JSON serialisation
    for row in rows:
        for key in ('start_date', 'end_date', 'created_at'):
            if row.get(key) and hasattr(row[key], 'isoformat'):
                row[key] = row[key].isoformat()
    cursor.close()
    conn.close()
    return jsonify(rows), 200


@delegation_bp.route('/delegations/<int:delegation_id>/revoke', methods=['POST'])
def revoke_delegation(delegation_id):
    """Allows the Original Signer to revoke one of their active delegations."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401
    if session['user_role'] != 'original_signer':
        return jsonify({'error': 'Only Original Signers can revoke delegations.'}), 403

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT * FROM delegations WHERE id = %s AND original_signer_id = %s",
        (delegation_id, session['user_id'])
    )
    delegation = cursor.fetchone()
    if not delegation:
        cursor.close()
        conn.close()
        return jsonify({'error': 'Delegation not found or access denied.'}), 404

    cursor.execute(
        "UPDATE delegations SET status = 'REVOKED' WHERE id = %s",
        (delegation_id,)
    )
    cursor.close()
    conn.close()
    return jsonify({'message': 'Delegation revoked successfully.'}), 200


@delegation_bp.route('/proxy-signers', methods=['GET'])
def list_proxy_signers():
    """Returns all registered proxy signers (for the delegation form dropdown)."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT id, name, email FROM users WHERE role = 'proxy_signer' ORDER BY name"
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(rows), 200
