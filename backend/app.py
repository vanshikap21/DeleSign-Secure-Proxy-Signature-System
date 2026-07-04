"""
app.py
------
Flask application entry point.
Registers all blueprints and configures the server.

Run with:
    python app.py
"""

import os
from flask import Flask, send_from_directory
from dotenv import load_dotenv

# Load .env before anything else
load_dotenv()

from database    import init_db
from auth        import auth_bp
from delegation  import delegation_bp
from signature   import signature_bp
from verification import verification_bp

app = Flask(__name__, static_folder=None)

# ── Configuration ─────────────────────────────────────────────────────────────
app.secret_key = os.getenv('SECRET_KEY', 'change-this-in-production')
app.config['SESSION_TYPE']       = 'filesystem'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024   # 16 MB upload limit

# ── Register Blueprints ───────────────────────────────────────────────────────
app.register_blueprint(auth_bp,         url_prefix='/api')
app.register_blueprint(delegation_bp,   url_prefix='/api')
app.register_blueprint(signature_bp,    url_prefix='/api')
app.register_blueprint(verification_bp, url_prefix='/api')

# ── Serve Frontend Static Files ───────────────────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), '..', 'frontend')

@app.route('/', defaults={'path': 'index.html'})
@app.route('/<path:path>')
def serve_frontend(path):
    """Serves any file from the frontend directory."""
    return send_from_directory(FRONTEND_DIR, path)


# ── Health Check ──────────────────────────────────────────────────────────────
@app.route('/api/health')
def health():
    return {'status': 'ok', 'message': 'Proxy Signature System is running.'}, 200


# ── Startup ───────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    print("=" * 60)
    print("  Proxy Signature Based Secure Document Auth System")
    print("=" * 60)
    print("[*] Initialising database tables...")
    init_db()
    print("[*] Starting Flask server on http://localhost:5000")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=int(os.getenv('PORT', 5001)))
