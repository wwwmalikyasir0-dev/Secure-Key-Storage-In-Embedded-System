TAYZ Vault — Phase 3 + File Encryption

1. Install dependencies in your project environment:
   python -m pip install Flask cryptography

2. Keep this structure together:
   app.py
   templates/index.html
   templates/login.html
   static/css/style.css
   static/js/app.js

3. Run:
   python app.py

4. Open http://localhost:5000 and sign in using the admin credentials
   printed in the terminal when the server starts (unless configured with
   TAYZ_ADMIN_USERNAME / TAYZ_ADMIN_PASSWORD environment variables).

File encryption:
- Select a file using Add File in the Encryption panel, choose Slot 0 or 1,
  then click Encrypt File & Download. The encrypted file is saved with .tayz.
- In Decryption, select that .tayz file, choose the SAME key slot, then click
  Decrypt File & Download. The original filename is restored.
- Upload limit: 50 MB. Files are processed in memory and are not saved to the
  server filesystem.
- File encryption uses AES-GCM from the cryptography package. The key is
  derived from the selected in-memory simulated key slot. Restarting the server,
  rotating that key, or zeroizing keys makes older files undecryptable. Keep a
  backup of the encrypted file and do not rotate/zeroize its key slot until it
  has been decrypted.

IMPORTANT: This remains an educational local simulator. The application's
existing text encryption and signature simulation are custom educational code,
not production-grade AES-CBC/ECDSA. Do not use this project to protect
important or irreplaceable data.
