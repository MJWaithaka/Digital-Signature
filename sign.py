from flask import Flask, request, render_template_string, redirect, url_for
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import json

app = Flask(__name__)

# --- SHARED GLOBAL DATA ---
# In a real app, this would be a database.
vault = {
    "Alice": {"keys": None, "inbox": []},
    "Bob": {"keys": None, "inbox": []}
}

def get_user_keys(username):
    if vault[username]["keys"] is None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        vault[username]["keys"] = {
            "private": private_key,
            "public": private_key.public_key()
        }
    return vault[username]["keys"]

# --- ROUTES ---

@app.route('/')
def home():
    return "<h1>Choose your Identity:</h1><a href='/user/Alice'>Login as Alice</a> | <a href='/user/Bob'>Login as Bob</a>"

@app.route('/user/<username>')
def user_dashboard(username):
    keys = get_user_keys(username) # Ensure keys exist
    messages = vault[username]["inbox"]
    return render_template_string('''
        <h1>Welcome, {{ user }}</h1>
        <p>Your Public Key is registered on the server.</p>
        <hr>
        <h3>Send a Signed Message:</h3>
        <form action="/send/{{ user }}" method="post">
            To: <select name="recipient"><option>Alice</option><option>Bob</option></select><br>
            Message: <input type="text" name="message"><br>
            <button type="submit">Sign & Send</button>
        </form>
        <hr>
        <h3>Your Inbox:</h3>
        {% for m in messages %}
            <div style="border:1px solid black; padding:10px; margin:5px;">
                <b>From:</b> {{ m.sender }}<br>
                <b>Message:</b> {{ m.content }}<br>
                <b>Signature:</b> <small>{{ m.signature[:30] }}...</small><br>
                <form action="/verify" method="post">
                    <input type="hidden" name="sender" value="{{ m.sender }}">
                    <input type="hidden" name="content" value="{{ m.content }}">
                    <input type="hidden" name="signature" value="{{ m.signature }}">
                    <button type="submit">Verify Signature</button>
                </form>
            </div>
        {% endfor %}
    ''', user=username, messages=messages)

@app.route('/send/<sender>', methods=['POST'])
def send_message(sender):
    recipient = request.form['recipient']
    content = request.form['message']
    
    # SIGNING (Using Sender's Private Key PR_s)
    keys = get_user_keys(sender)
    signature = keys["private"].sign(
        content.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    
    # POST TO RECIPIENT'S INBOX
    vault[recipient]["inbox"].append({
        "sender": sender,
        "content": content,
        "signature": signature.hex()
    })
    return redirect(url_for('user_dashboard', username=sender))

@app.route('/verify', methods=['POST'])
def verify():
    sender = request.form['sender']
    content = request.form['content'].encode()
    signature = bytes.fromhex(request.form['signature'])
    
    # VERIFICATION (Using Sender's Public Key PU_s from the vault)
    sender_public_key = vault[sender]["keys"]["public"]
    
    try:
        sender_public_key.verify(
            signature,
            content,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return "<h1>✅ SUCCESS: Signature is valid!</h1><p>The message definitely came from " + sender + ".</p>"
    except:
        return "<h1>❌ FAILED: Signature invalid!</h1><p>Warning: The message or signature was altered.</p>"

if __name__ == '__main__':
    app.run(debug=True, port=5000)