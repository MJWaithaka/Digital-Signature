import base64
import hashlib
from flask import Flask, render_template, request, jsonify
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True

def derive_key(secret_string):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'academic_salt_123', 
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(secret_string.encode()))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/hash', methods=['POST'])
def api_hash():
    data = request.json.get('data', '')
    digest = hashlib.sha256(data.encode('utf-8')).hexdigest()
    return jsonify({"hash": digest})

@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    data = request.json.get('data', '')
    key_string = request.json.get('key', '')
    try:
        key = derive_key(key_string)
        f = Fernet(key)
        encrypted = f.encrypt(data.encode('utf-8')).decode('utf-8')
        return jsonify({"encrypted": encrypted}) 
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    key_string = request.json.get('key', '')
    mac_to_decrypt = request.json.get('data', '')
    
    try:
        key = derive_key(key_string)
        f = Fernet(key)
        decrypted = f.decrypt(mac_to_decrypt.encode('utf-8')).decode('utf-8')
        return jsonify({"decrypted": decrypted})
    except InvalidToken:
        return jsonify({"error": "DECRYPT FAIL"})
    except Exception as e:
        return jsonify({"error": "INVALID FORMAT"})

if __name__ == '__main__':
    app.run(debug=True)