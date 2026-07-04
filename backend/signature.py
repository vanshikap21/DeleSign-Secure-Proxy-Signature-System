"""
signature.py
------------
Handles document upload, proxy signing, and signature history.

Proxy Signature Concept:
  In a standard proxy signature scheme, the proxy signing key is derived
  from the delegation warrant and the proxy's private key. This educational
  implementation approximates that concept:

  ProxySignature = RSA_Sign(
      PrivateKey(proxy),
      SHA256( SHA256(document) || SHA256(warrant) )
  )

  This binds the document hash to the delegation warrant, so a verifier
  can confirm:
    1. The proxy's key produced the signature.
    2. The signature is tied to a specific warrant (and therefore to the
       original signer's authority).
"""

import os
import hashlib
import json
from datetime import date, datetime
from flask import Blueprint, request, session, jsonify
from werkzeug.utils import secure_filename
from Crypto.Signature import pkcs1_15
from Crypto.Hash     import SHA256

from database  import get_db_connection
from auth      import load_private_key
from delegation import verify_warrant_signature

signature_bp = Blueprint('signature', __name__)

UPLOAD_FOLDER   = os.path.join(os.path.dirname(__file__), '..', 'uploads')
ALLOWED_EXTENSIONS = {'pdf', 'docx', 'txt'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def sha256_file(filepath: str) -> str:
    """Computes the SHA-256 hash of a file's binary content."""
    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def create_proxy_signature(document_hash: str,
                            warrant_data_json: str,
                            proxy_user_id: int) -> str:
    """
    Creates a proxy signature:
      combined = SHA256(document_hash_bytes + warrant_bytes)
      signature = RSA_Sign(proxy_private_key, combined)

    Returns the hex-encoded signature.
    """
    private_key   = load_private_key(proxy_user_id)
    if not private_key:
        raise FileNotFoundError("Proxy private key not found.")

    doc_hash_bytes  = bytes.fromhex(document_hash)
    warrant_bytes   = warrant_data_json.encode('utf-8')

    # Combine document hash + warrant to bind the signature to both
    combined_hash = hashlib.sha256(doc_hash_bytes + warrant_bytes).digest()

    h   = SHA256.new(combined_hash)
    sig = pkcs1_15.new(private_key).sign(h)
    return sig.hex()


# ── Document Upload ───────────────────────────────────────────────────────────

@signature_bp.route('/documents/upload', methods=['POST'])
def upload_document():
    """Accepts a document upload and stores it with its SHA-256 hash."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    if 'file' not in request.files:
        return jsonify({'error': 'No file part in request.'}), 400

    f = request.files['file']
    if f.filename == '':
        return jsonify({'error': 'No file selected.'}), 400
    if not allowed_file(f.filename):
        return jsonify({'error': 'File type not allowed. Use PDF, DOCX, or TXT.'}), 400

    filename = secure_filename(f.filename)
    # Prepend timestamp to avoid collisions
    unique_name = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{filename}"
    filepath    = os.path.join(UPLOAD_FOLDER, unique_name)
    f.save(filepath)

    file_hash = sha256_file(filepath)

    conn   = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO documents (filename, filepath, uploaded_by, file_hash) VALUES (%s,%s,%s,%s)",
        (unique_name, filepath, session['user_id'], file_hash)
    )
    doc_id = cursor.lastrowid
    cursor.close()
    conn.close()

    return jsonify({
        'message':     'Document uploaded successfully.',
        'document_id': doc_id,
        'filename':    unique_name,
        'sha256_hash': file_hash
    }), 201


@signature_bp.route('/documents', methods=['GET'])
def list_documents():
    """Returns all documents visible to the logged-in user."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT d.*, u.name AS uploader_name
           FROM documents d
           JOIN users u ON u.id = d.uploaded_by
           ORDER BY d.uploaded_at DESC"""
    )
    rows = cursor.fetchall()
    for row in rows:
        if row.get('uploaded_at') and hasattr(row['uploaded_at'], 'isoformat'):
            row['uploaded_at'] = row['uploaded_at'].isoformat()
    cursor.close()
    conn.close()
    return jsonify(rows), 200


# ── Document Signing ──────────────────────────────────────────────────────────

@signature_bp.route('/documents/<int:doc_id>/sign', methods=['POST'])
def sign_document(doc_id):
    """
    Proxy Signer signs a document using an active, valid delegation.

    Steps:
      1. Fetch the document and validate it exists.
      2. Fetch the delegation and validate it is ACTIVE and not expired.
      3. Verify the warrant's own RSA signature (proof that the original
         signer really created it).
      4. Generate the proxy signature.
      5. Store the signature.
    """
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401
    if session['user_role'] != 'proxy_signer':
        return jsonify({'error': 'Only Proxy Signers can sign documents.'}), 403

    data          = request.get_json()
    delegation_id = data.get('delegation_id')
    proxy_id      = session['user_id']

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Step 1: Fetch document
    cursor.execute("SELECT * FROM documents WHERE id = %s", (doc_id,))
    doc = cursor.fetchone()
    if not doc:
        cursor.close(); conn.close()
        return jsonify({'error': 'Document not found.'}), 404

    # Step 2: Validate delegation
    cursor.execute(
        "SELECT * FROM delegations WHERE id = %s AND proxy_signer_id = %s",
        (delegation_id, proxy_id)
    )
    delegation = cursor.fetchone()
    if not delegation:
        cursor.close(); conn.close()
        return jsonify({'error': 'Delegation not found or not assigned to you.'}), 404

    today = date.today()
    start = delegation['start_date']
    end   = delegation['end_date']
    if isinstance(start, str): start = date.fromisoformat(start)
    if isinstance(end,   str): end   = date.fromisoformat(end)

    if delegation['status'] == 'REVOKED':
        cursor.close(); conn.close()
        return jsonify({'error': 'This delegation has been revoked.'}), 403
    if today < start or today > end:
        # Auto-expire if past end date
        if today > end:
            cursor.execute("UPDATE delegations SET status='EXPIRED' WHERE id=%s", (delegation_id,))
        cursor.close(); conn.close()
        return jsonify({'error': 'Delegation is not valid for today\'s date.'}), 403

    # Step 3: Verify the warrant signature
    warrant_dict = json.loads(delegation['warrant_data'])
    if not verify_warrant_signature(warrant_dict,
                                     delegation['warrant_signature'],
                                     delegation['original_signer_id']):
        cursor.close(); conn.close()
        return jsonify({'error': 'Delegation warrant signature is invalid!'}), 403

    # Step 4: Generate proxy signature
    try:
        proxy_sig = create_proxy_signature(
            doc['file_hash'],
            delegation['warrant_data'],
            proxy_id
        )
    except FileNotFoundError:
        cursor.close(); conn.close()
        return jsonify({'error': 'Proxy private key not found.'}), 500

    # Step 5: Persist signature
    cursor.execute(
        "INSERT INTO signatures (document_id, delegation_id, signature_data) VALUES (%s,%s,%s)",
        (doc_id, delegation_id, proxy_sig)
    )
    sig_id = cursor.lastrowid
    cursor.close(); conn.close()

    return jsonify({
        'message':      'Document signed successfully.',
        'signature_id': sig_id,
        'signature':    proxy_sig[:64] + '...'   # Show truncated for UI
    }), 201


@signature_bp.route('/signatures', methods=['GET'])
def list_signatures():
    """Returns all signatures created by the logged-in proxy signer."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.*, doc.filename, del.permission,
                  ou.name AS original_signer_name, pu.name AS proxy_signer_name
           FROM signatures s
           JOIN documents   doc ON doc.id = s.document_id
           JOIN delegations del ON del.id = s.delegation_id
           JOIN users       ou  ON ou.id  = del.original_signer_id
           JOIN users       pu  ON pu.id  = del.proxy_signer_id
           WHERE del.proxy_signer_id = %s
           ORDER BY s.signed_at DESC""",
        (session['user_id'],)
    )
    rows = cursor.fetchall()
    for row in rows:
        if row.get('signed_at') and hasattr(row['signed_at'], 'isoformat'):
            row['signed_at'] = row['signed_at'].isoformat()
    cursor.close(); conn.close()
    return jsonify(rows), 200


@signature_bp.route('/signatures/download/<int:sig_id>', methods=['GET'])
def download_signature(sig_id):
    """Returns the full signature hex for a given signature ID."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required.'}), 401

    conn   = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM signatures WHERE id = %s", (sig_id,))
    row = cursor.fetchone()
    cursor.close(); conn.close()

    if not row:
        return jsonify({'error': 'Signature not found.'}), 404
    if row.get('signed_at') and hasattr(row['signed_at'], 'isoformat'):
        row['signed_at'] = row['signed_at'].isoformat()
    return jsonify(row), 200
