# SecureBox
Hybrid encrypted cloud storage (CENG625). Files are encrypted in the browser with AES-256-GCM; the AES key is
encrypted with RSA-3072-OAEP (SHA-256). The Flask server stores only ciphertext and wrapped keys.

## Requirements
Windows 11, Python 3.10+, Chrome or Edge. Node.js 20+ only for the crypto tests.

## Install and run (PowerShell, in this folder)
    py -m venv venv
    .\venv\Scripts\python -m pip install -r requirements.txt
    .\venv\Scripts\python app.py
Open http://127.0.0.1:5000. Stop with Ctrl+C.

## Configuration
No setup needed. The database and session secret are created in `instance/` (never commit it).
Port and 10 MB limit are set in `app.py` (also change the limit in `static/app.js`).

## Tests
    .\venv\Scripts\python -m unittest discover tests
    node --test tests/test_crypto.mjs

## Tamper demo
Upload a file, run `.\venv\Scripts\python tamper.py`, then download it: decryption must fail.

## Limitations
- Private keys stay in one browser profile. Clearing site data loses access; there is no recovery.
- No digital signatures: a malicious server could forge a new file for a user.
- The server supplies public keys and JavaScript, so it must be trusted for both. Compare fingerprints.
- Local HTTP only; a real deployment needs HTTPS. No login rate limiting. File names are not encrypted.
- Sharing cannot be revoked.
