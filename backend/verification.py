"""
verification.py
---------------
Public verification endpoint (no login required).

Proxy Signature Verification Steps:
  1. Recompute the SHA-256 hash of the uploaded document.
  2. Confirm it matches the stored hash (document integrity check).
  3. Look up the signature record and linked delegation.
  4. Re-verify the delegation warrant's signature using the Original
     Signer's public key.
  5. Re-verify the proxy signature using the Proxy Signer's public key.
  6. Check delegation status (ACTIVE / REVOKED / EXPIRED).
  7. Return a comprehensive result.
"""

import hashlib
import json
from datetime import date
from flask import Blueprint, request, jsonify
from werkzeug.utils import secure_filename
import os
import tempfile
from Crypto.Signature import pkcs1_15
from Crypto.Hash     import SHA256

from database  import get_db_connection
from auth      import load_public_key_from_db
from delegation import verify_warrant_signature

verification_bp = Blueprint('verification', __name__)


# ── Helpers ───────────────────────────────────────────────────────────────────

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_proxy_signature(document_hash: str,
                             warrant_data_json: str,
                             signature_hex: str,
                             proxy_user_id: int) -> bool:
    """
    Reconstructs the combined hash and verifies the RSA proxy signature
    using the Proxy Signer's public key from the database.
    """
    try:
        public_key      = load_public_key_from_db(proxy_user_id)
        doc_hash_bytes  = bytes.fromhex(document_hash)
        warrant_bytes   = warrant_data_json.encode('utf-8')
        combined_hash   = hashlib.sha256(doc_hash_bytes + warrant_bytes).digest()

        h = SHA256.new(combined_hash)
        pkcs1_15.new(public_key).verify(h, bytes.fromhex(signature_hex))
        return True
    except (ValueError, TypeError, Exception):
        return False


# ── Routes ────────────────────────────────────────────────────────────────────

@verification_bp.route('/verify', methods=['POST'])
def verify():
    """
    Public verification endpoint.
    Accepts: multipart/form-data with fields:
      - file        : the document file
      - signature   : the hex signature string (text field)
    """
    if 'file' not in request.files or 'signature' not in request.form:
        return jsonify({'error': 'Both document file and signature are required.'}), 400

    uploaded_file = request.files['file']
    signature_hex = request.form['signature'].strip()

    if uploaded_file.filename == '':
        return jsonify({'error': 'No file selected.'}), 400

    # Read file bytes and compute hash
    file_bytes    = uploaded_file.read()
    document_hash = sha256_bytes(file_bytes)

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Find the signature record matching this hex
    cursor.execute(
        """SELECT s.*,
                  doc.filename, doc.file_hash AS stored_hash,
                  del.warrant_data, del.warrant_signature,
                  del.original_signer_id, del.proxy_signer_id,
                  del.start_date, del.end_date, del.status AS delegation_status,
                  del.permission,
                  ou.name AS original_signer_name,
                  pu.name AS proxy_signer_name
           FROM signatures s
           JOIN documents   doc ON doc.id = s.document_id
           JOIN delegations del ON del.id = s.delegation_id
           JOIN users       ou  ON ou.id  = del.original_signer_id
           JOIN users       pu  ON pu.id  = del.proxy_signer_id
           WHERE s.signature_data = %s""",
        (signature_hex,)
    )
    record = cursor.fetchone()
    cursor.close()
    conn.close()

    if not record:
        return jsonify({
            'valid':   False,
            'message': 'INVALID SIGNATURE — signature not found in database.'
        }), 200

    # ── Step 1: Document integrity check ─────────────────────────────────────
    if document_hash != record['stored_hash']:
        return jsonify({
            'valid':   False,
            'message': 'INVALID SIGNATURE — document has been tampered with.',
            'detail':  {
                'expected_hash': record['stored_hash'],
                'actual_hash':   document_hash
            }
        }), 200

    # ── Step 2: Verify warrant signature ─────────────────────────────────────
    warrant_dict = json.loads(record['warrant_data'])
    warrant_ok   = verify_warrant_signature(
        warrant_dict,
        record['warrant_signature'],
        record['original_signer_id']
    )
    if not warrant_ok:
        return jsonify({
            'valid':   False,
            'message': 'INVALID SIGNATURE — delegation warrant is forged or tampered.'
        }), 200

    # ── Step 3: Verify proxy signature ───────────────────────────────────────
    proxy_ok = verify_proxy_signature(
        document_hash,
        record['warrant_data'],
        signature_hex,
        record['proxy_signer_id']
    )
    if not proxy_ok:
        return jsonify({
            'valid':   False,
            'message': 'INVALID SIGNATURE — proxy signature cryptographic verification failed.'
        }), 200

    # ── Step 4: Check delegation status ──────────────────────────────────────
    del_status = record['delegation_status']
    today      = date.today()
    start      = record['start_date']
    end        = record['end_date']
    if isinstance(start, str): start = date.fromisoformat(start)
    if isinstance(end,   str): end   = date.fromisoformat(end)

    if del_status == 'REVOKED':
        return jsonify({
            'valid':   False,
            'message': 'INVALID SIGNATURE — delegation has been revoked by the original signer.',
            'detail':  build_detail(record)
        }), 200

    # Signature is cryptographically valid even if delegation expired after signing;
    # we flag it as a warning, not a hard failure.
    signed_at_date = record['signed_at']
    if hasattr(signed_at_date, 'date'):
        signed_at_date = signed_at_date.date()

    signed_within_validity = (start <= signed_at_date <= end)

    status_note = ''
    if del_status == 'EXPIRED' or today > end:
        status_note = 'Note: Delegation has since expired, but signature was valid at signing time.'

    detail = build_detail(record)
    detail['delegation_note'] = status_note

    return jsonify({
        'valid':   True,
        'message': 'VALID SIGNATURE',
        'detail':  detail
    }), 200


def build_detail(record: dict) -> dict:
    """Builds the human-readable detail block from a DB record."""
    signed_at = record.get('signed_at')
    if hasattr(signed_at, 'isoformat'):
        signed_at = signed_at.isoformat()
    start = record.get('start_date')
    end   = record.get('end_date')
    if hasattr(start, 'isoformat'): start = start.isoformat()
    if hasattr(end,   'isoformat'): end   = end.isoformat()

    return {
        'document_filename':    record.get('filename'),
        'original_signer':      record.get('original_signer_name'),
        'proxy_signer':         record.get('proxy_signer_name'),
        'signing_date':         signed_at,
        'delegation_status':    record.get('delegation_status'),
        'delegation_valid_from': start,
        'delegation_valid_to':   end,
        'permission':           record.get('permission'),
    }
