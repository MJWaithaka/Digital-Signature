import json
import base64
from flask import Flask, request, render_template_string
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

app = Flask(__name__)

# Key 'K' - Shared between Alice and Bob
# In a real app, this would be a 32-byte secret.
key = Fernet.generate_key()
cipher_suite = Fernet(key)

@app.route('/')
def index():
    return render_template_string('''
        <h1>Step 1: Compose Message (M)</h1>
        <form action="/process_signing" method="post">
            <textarea name="message" rows="4" cols="50">Pay Alice 5000 KES</textarea><br><br>
            <button type="submit">Step 2: Generate Signature</button>
        </form>
    ''')

@app.route('/process_signing', methods=['POST'])
def process_signing():
    m = request.form['message']
    m_bytes = m.encode()

    # --- SENDER SIDE PROCESSING ---
    # 1. Hashing H(M)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(m_bytes)
    h_m = digest.finalize().hex()

    # 2. Symmetric Encryption E(K, H(M))
    signature = cipher_suite.encrypt(h_m.encode()).decode()

    # 3. Create the Packet (M || Signature)
    packet = {
        "message": m,
        "signature": signature
    }

    return render_template_string('''
        <h1>Step 2: The Signing Process</h1>
        <table border="1" cellpadding="10">
            <tr><td><b>Original Message (M)</b></td><td>{{ m }}</td></tr>
            <tr><td><b>Calculated Hash H(M)</b></td><td><small>{{ h_m }}</small></td></tr>
            <tr><td><b>Encrypted Hash E(K, H(M))</b></td><td><small>{{ sig }}</small></td></tr>
        </table>
        
        <h2>Step 3: Man-in-the-Middle (The "Network Wire")</h2>
        <p>This is the packet <i>before</i> it reaches the receiver. Feel free to tamper with it!</p>
        <form action="/process_verification" method="post">
            <textarea name="tampered_packet" rows="10" cols="60">{{ packet_json }}</textarea><br><br>
            <button type="submit">Step 4: Send to Receiver & Verify</button>
        </form>
    ''', m=m, h_m=h_m, sig=signature, packet_json=json.dumps(packet, indent=4))

@app.route('/process_verification', methods=['POST'])
def process_verification():
    # Receive the (potentially tampered) packet
    packet_data = json.loads(request.form['tampered_packet'])
    m_prime = packet_data['message']
    sig_prime = packet_data['signature']

    # --- RECEIVER SIDE PROCESSING ---
    error_log = ""
    
    # Path 1: Re-calculate Hash H(M')
    digest = hashes.Hash(hashes.SHA256())
    digest.update(m_prime.encode())
    calculated_h_m = digest.finalize().hex()

    # Path 2: Decrypt Signature D(K, S')
    try:
        decrypted_h_m = cipher_suite.decrypt(sig_prime.encode()).decode()
    except Exception:
        decrypted_h_m = "DECRYPTION FAILED"
        error_log = "Signature could not be decrypted. It may have been corrupted."

    # Compare
    match = (calculated_h_m == decrypted_h_m)

    return render_template_string('''
        <h1>Step 4: Receiver's Verification</h1>
        <div style="display: flex; gap: 20px;">
            <div style="border: 1px solid black; padding: 10px; flex: 1;">
                <h3>Path A (H)</h3>
                <p>Hash of received message:</p>
                <code>{{ calc }}</code>
            </div>
            <div style="border: 1px solid black; padding: 10px; flex: 1;">
                <h3>Path B (D)</h3>
                <p>Decrypted hash from signature:</p>
                <code>{{ dec }}</code>
            </div>
        </div>
        
        <div style="text-align: center; margin-top: 30px; padding: 20px; border: 3px solid {{ 'green' if match else 'red' }};">
            <h2>Result: {{ 'COMPARE SUCCESS' if match else 'COMPARE FAILED' }}</h2>
            {% if not match %}
                <p style="color: red;"><b>ALERT:</b> The calculated hash and decrypted hash do not match! The message is unauthentic.</p>
            {% else %}
                <p style="color: green;">The hashes match. Message integrity and authenticity confirmed.</p>
            {% endif %}
            <p>{{ error_log }}</p>
        </div>
        <br><a href="/">Start Over</a>
    ''', calc=calculated_h_m, dec=decrypted_h_m, match=match, error_log=error_log)

if __name__ == '__main__':
    app.run(debug=True)