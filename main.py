import os
import sys
import json
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

# ---------------------------
# Utility: generate and load RSA keys
# ---------------------------
def generate_rsa_keypair(public_key_path="public_key.pem", private_key_path="private_key.pem", key_size=2048):
    """Generate RSA key pair and save to files"""
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    # Get public key from private key
    public_key = private_key.public_key()
    
    # Serialize and save private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    with open(private_key_path, "wb") as f:
        f.write(private_pem)
    
    # Serialize and save public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    with open(public_key_path, "wb") as f:
        f.write(public_pem)
    
    print(f"[+] RSA key pair generated:")
    print(f"    Public key: {public_key_path}")
    print(f"    Private key: {private_key_path}")

# ---------------------------
# Utility: load RSA keys
# ---------------------------
def load_public_key(pubkey_path: str):
    with open(pubkey_path, "rb") as f:
        return serialization.load_pem_public_key(f.read(), backend=default_backend())

def load_private_key(privkey_path: str, password=None):
    with open(privkey_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password, backend=default_backend())

# ---------------------------
# Hybrid Encryption
# ---------------------------
def encrypt_file(file_path: str, pubkey_path: str, output_bundle="encrypted_package.json"):
    # Load recipient public key
    recipient_pubkey = load_public_key(pubkey_path)

    # Generate AES key + IV
    aes_key = os.urandom(32)  # AES-256
    iv = os.urandom(16)

    # Encrypt file with AES-256-CBC
    with open(file_path, "rb") as f:
        plaintext = f.read()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    # Pad plaintext to 16 bytes (AES block size)
    padding_len = 16 - (len(plaintext) % 16)
    padded_plaintext = plaintext + bytes([padding_len]) * padding_len

    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

    # Encrypt AES key with RSA public key (OAEP)
    encrypted_aes_key = recipient_pubkey.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Save as JSON bundle (Base64 encoded for portability)
    bundle = {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_key": base64.b64encode(encrypted_aes_key).decode(),
        "iv": base64.b64encode(iv).decode(),
        "original_filename": os.path.basename(file_path),
    }

    with open(output_bundle, "w") as f:
        json.dump(bundle, f)

    print(f"[+] File encrypted and saved as {output_bundle}")


# ---------------------------
# Hybrid Decryption
# ---------------------------
def decrypt_file(bundle_path: str, privkey_path: str, output_file=None, password=None):
    # Load private key
    recipient_privkey = load_private_key(privkey_path, password=password)

    # Load bundle
    with open(bundle_path, "r") as f:
        bundle = json.load(f)

    ciphertext = base64.b64decode(bundle["ciphertext"])
    encrypted_aes_key = base64.b64decode(bundle["encrypted_key"])
    iv = base64.b64decode(bundle["iv"])
    original_filename = bundle["original_filename"]

    # Decrypt AES key
    aes_key = recipient_privkey.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Decrypt file with AES-256-CBC
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove padding
    padding_len = padded_plaintext[-1]
    plaintext = padded_plaintext[:-padding_len]

    if not output_file:
        output_file = "decrypted_" + original_filename

    with open(output_file, "wb") as f:
        f.write(plaintext)

    print(f"[+] File decrypted and saved as {output_file}")


# ---------------------------
# CLI Usage
# ---------------------------
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  Generate keys: python main.py generate")
        print("  Encrypt: python main.py encrypt <file> [recipient_pub.pem]")
        print("  Decrypt: python main.py decrypt <bundle.json> [recipient_priv.pem]")
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == "generate":
        generate_rsa_keypair()
    elif mode == "encrypt":
        if len(sys.argv) == 3:
            # Use default public key if not specified
            pubkey_path = "public_key.pem"
            if not os.path.exists(pubkey_path):
                print(f"[!] Public key {pubkey_path} not found. Generating new key pair...")
                generate_rsa_keypair()
            encrypt_file(sys.argv[2], pubkey_path)
        elif len(sys.argv) == 4:
            encrypt_file(sys.argv[2], sys.argv[3])
        else:
            print("Invalid usage for encrypt")
    elif mode == "decrypt":
        if len(sys.argv) == 3:
            # Use default private key if not specified
            privkey_path = "private_key.pem"
            if not os.path.exists(privkey_path):
                print(f"[!] Private key {privkey_path} not found.")
                sys.exit(1)
            decrypt_file(sys.argv[2], privkey_path)
        elif len(sys.argv) == 4:
            decrypt_file(sys.argv[2], sys.argv[3])
        else:
            print("Invalid usage for decrypt")
    else:
        print("Invalid mode. Use 'generate', 'encrypt', or 'decrypt'")
