#!/usr/bin/env python3
"""
JWT Pentesting Lab - Vulnerable API
Author: Sergio Cabrera (Nekro) - X Sec Community (xsec.sh)
Purpose: Educational lab to demonstrate JWT attack vectors

VULNERABILITIES IMPLEMENTED:
1. None Algorithm Attack
2. Algorithm Confusion (RS256 to HS256)
3. Weak Secret (bruteforceable)
4. Signature Not Verified
"""

from flask import Flask, request, jsonify
import jwt
import base64
import json
import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)

# ============================================================================
# VULNERABLE CONFIGURATIONS
# ============================================================================

# Vulnerability: Weak secret (easily bruteforceable - common in rockyou.txt)
WEAK_SECRET = "secret"

# RSA keys for algorithm confusion attack
PRIVATE_KEY = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)
PUBLIC_KEY = PRIVATE_KEY.public_key()

PUBLIC_KEY_PEM = PUBLIC_KEY.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode('utf-8')

PRIVATE_KEY_PEM = PRIVATE_KEY.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
).decode('utf-8')

# In-memory user store
users_db = {
    "admin": {"password": "admin123", "role": "admin"},
}

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def base64url_decode(data):
    """Decode base64url without padding"""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += '=' * padding
    return base64.urlsafe_b64decode(data)

def base64url_encode(data):
    """Encode to base64url without padding"""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('utf-8')

def generate_token_hs256(username, role):
    """Generate HS256 token with weak secret"""
    payload = {
        "sub": username,
        "role": role,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }
    return jwt.encode(payload, WEAK_SECRET, algorithm='HS256')

def generate_token_rs256(username, role):
    """Generate RS256 token"""
    payload = {
        "sub": username,
        "role": role,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }
    return jwt.encode(payload, PRIVATE_KEY_PEM, algorithm='RS256')

# ============================================================================
# PUBLIC ENDPOINTS
# ============================================================================

@app.route('/', methods=['GET'])
def index():
    """API information"""
    return jsonify({
        "name": "JWT Pentesting Lab",
        "version": "1.0",
        "author": "Sergio Cabrera",
        "endpoints": {
            "POST /register": "Register new user",
            "POST /login": "Login and get JWT (HS256)",
            "POST /login-rs256": "Login and get JWT (RS256)",
            "GET /public-key": "Get RSA public key",
            "GET /profile/none-vuln": "Vulnerable to None Algorithm",
            "GET /profile/alg-confusion": "Vulnerable to Algorithm Confusion",
            "GET /profile/no-verify": "Signature Not Verified",
            "GET /profile/weak-secret": "Uses weak secret",
            "GET /admin/*": "Admin panels (same vulnerabilities)"
        }
    })

@app.route('/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Username and password required"}), 400
    
    username = data['username']
    password = data['password']
    
    if username in users_db:
        return jsonify({"error": "User already exists"}), 409
    
    users_db[username] = {"password": password, "role": "user"}
    
    return jsonify({
        "message": f"User '{username}' registered successfully",
        "role": "user"
    }), 201

@app.route('/login', methods=['POST'])
def login():
    """Login and receive HS256 JWT"""
    data = request.get_json()
    
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Username and password required"}), 400
    
    username = data['username']
    password = data['password']
    
    if username not in users_db or users_db[username]['password'] != password:
        return jsonify({"error": "Invalid credentials"}), 401
    
    role = users_db[username]['role']
    token = generate_token_hs256(username, role)
    
    return jsonify({
        "message": "Login successful",
        "token": token,
        "token_type": "HS256",
        "user": username,
        "role": role
    })

@app.route('/login-rs256', methods=['POST'])
def login_rs256():
    """Login and receive RS256 JWT"""
    data = request.get_json()
    
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Username and password required"}), 400
    
    username = data['username']
    password = data['password']
    
    if username not in users_db or users_db[username]['password'] != password:
        return jsonify({"error": "Invalid credentials"}), 401
    
    role = users_db[username]['role']
    token = generate_token_rs256(username, role)
    
    return jsonify({
        "message": "Login successful",
        "token": token,
        "token_type": "RS256",
        "user": username,
        "role": role
    })

@app.route('/public-key', methods=['GET'])
def get_public_key():
    """Expose public key - needed for Algorithm Confusion attack"""
    return jsonify({
        "public_key": PUBLIC_KEY_PEM,
        "algorithm": "RS256"
    })

# ============================================================================
# VULNERABLE ENDPOINTS - NONE ALGORITHM
# ============================================================================

@app.route('/profile/none-vuln', methods=['GET'])
def profile_none_vulnerable():
    """VULNERABILITY: None Algorithm Attack"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        if len(parts) < 2:
            return jsonify({"error": "Invalid token format"}), 401
        
        header = json.loads(base64url_decode(parts[0]))
        alg = header.get('alg', '').lower()
        
        # VULNERABILITY: Accepts none algorithm
        if alg == 'none':
            payload = json.loads(base64url_decode(parts[1]))
        else:
            payload = jwt.decode(token, WEAK_SECRET, algorithms=['HS256', 'none'])
        
        return jsonify({
            "message": "Profile accessed",
            "vulnerability": "None Algorithm",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

@app.route('/admin/none-vuln', methods=['GET'])
def admin_none_vulnerable():
    """Admin panel - None Algorithm vulnerable"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        header = json.loads(base64url_decode(parts[0]))
        alg = header.get('alg', '').lower()
        
        if alg == 'none':
            payload = json.loads(base64url_decode(parts[1]))
        else:
            payload = jwt.decode(token, WEAK_SECRET, algorithms=['HS256', 'none'])
        
        if payload.get('role') != 'admin':
            return jsonify({"error": "Admin access required", "your_role": payload.get('role')}), 403
        
        return jsonify({
            "message": "🎉 ADMIN ACCESS GRANTED!",
            "vulnerability": "None Algorithm Attack successful!",
            "flag": "FLAG{n0n3_4lg0r1thm_byp4ss3d}",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

# ============================================================================
# VULNERABLE ENDPOINTS - ALGORITHM CONFUSION
# ============================================================================

@app.route('/profile/alg-confusion', methods=['GET'])
def profile_alg_confusion():
    """VULNERABILITY: Algorithm Confusion (RS256 to HS256)"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        header = json.loads(base64url_decode(parts[0]))
        alg = header.get('alg', 'RS256')
        
        if alg == 'RS256':
            payload = jwt.decode(token, PUBLIC_KEY_PEM, algorithms=['RS256'])
        elif alg == 'HS256':
            # VULNERABILITY: Uses PUBLIC KEY as HMAC secret!
            payload = jwt.decode(token, PUBLIC_KEY_PEM, algorithms=['HS256'])
        else:
            return jsonify({"error": "Unsupported algorithm"}), 401
        
        return jsonify({
            "message": "Profile accessed",
            "vulnerability": "Algorithm Confusion",
            "user": payload.get('sub'),
            "role": payload.get('role'),
            "algorithm_used": alg
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

@app.route('/admin/alg-confusion', methods=['GET'])
def admin_alg_confusion():
    """Admin panel - Algorithm Confusion vulnerable"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        header = json.loads(base64url_decode(parts[0]))
        alg = header.get('alg', 'RS256')
        
        if alg == 'RS256':
            payload = jwt.decode(token, PUBLIC_KEY_PEM, algorithms=['RS256'])
        elif alg == 'HS256':
            payload = jwt.decode(token, PUBLIC_KEY_PEM, algorithms=['HS256'])
        else:
            return jsonify({"error": "Unsupported algorithm"}), 401
        
        if payload.get('role') != 'admin':
            return jsonify({"error": "Admin access required", "your_role": payload.get('role')}), 403
        
        return jsonify({
            "message": "🎉 ADMIN ACCESS GRANTED!",
            "vulnerability": "Algorithm Confusion Attack successful!",
            "flag": "FLAG{4lg0r1thm_c0nfus10n_rs256_t0_hs256}",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

# ============================================================================
# VULNERABLE ENDPOINTS - NO SIGNATURE VERIFICATION
# ============================================================================

@app.route('/profile/no-verify', methods=['GET'])
def profile_no_verify():
    """VULNERABILITY: Signature Not Verified"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        if len(parts) < 2:
            return jsonify({"error": "Invalid token format"}), 401
        
        # VULNERABILITY: Never verifies signature!
        payload = json.loads(base64url_decode(parts[1]))
        
        return jsonify({
            "message": "Profile accessed",
            "vulnerability": "Signature Not Verified",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

@app.route('/admin/no-verify', methods=['GET'])
def admin_no_verify():
    """Admin panel - No signature verification"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        parts = token.split('.')
        if len(parts) < 2:
            return jsonify({"error": "Invalid token format"}), 401
        
        payload = json.loads(base64url_decode(parts[1]))
        
        if payload.get('role') != 'admin':
            return jsonify({"error": "Admin access required", "your_role": payload.get('role')}), 403
        
        return jsonify({
            "message": "🎉 ADMIN ACCESS GRANTED!",
            "vulnerability": "Signature Not Verified - Attack successful!",
            "flag": "FLAG{s1gn4tur3_n0t_v3r1f13d}",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

# ============================================================================
# VULNERABLE ENDPOINTS - WEAK SECRET
# ============================================================================

@app.route('/profile/weak-secret', methods=['GET'])
def profile_weak_secret():
    """VULNERABILITY: Weak Secret (bruteforceable)"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        payload = jwt.decode(token, WEAK_SECRET, algorithms=['HS256'])
        
        return jsonify({
            "message": "Profile accessed",
            "vulnerability": "Weak Secret",
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

@app.route('/admin/weak-secret', methods=['GET'])
def admin_weak_secret():
    """Admin panel - Weak secret"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Authorization header required"}), 401
    
    token = auth_header.split(' ')[1]
    
    try:
        payload = jwt.decode(token, WEAK_SECRET, algorithms=['HS256'])
        
        if payload.get('role') != 'admin':
            return jsonify({"error": "Admin access required", "your_role": payload.get('role')}), 403
        
        return jsonify({
            "message": "🎉 ADMIN ACCESS GRANTED!",
            "vulnerability": "Weak Secret Attack successful!",
            "flag": "FLAG{w34k_s3cr3t_cr4ck3d}",
            "secret_was": WEAK_SECRET,
            "user": payload.get('sub'),
            "role": payload.get('role')
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 401

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║            JWT PENTESTING LAB - X Sec Community               ║
    ╠═══════════════════════════════════════════════════════════════╣
    ║  Vulnerabilities:                                             ║
    ║  1. None Algorithm Attack        → /*/none-vuln               ║
    ║  2. Algorithm Confusion          → /*/alg-confusion           ║
    ║  3. Signature Not Verified       → /*/no-verify               ║
    ║  4. Weak Secret (bruteforceable) → /*/weak-secret             ║
    ╠═══════════════════════════════════════════════════════════════╣
    ║  Server running on http://localhost:5000                      ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=5000, debug=True)
