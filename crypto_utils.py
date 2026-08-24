import os
import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Folder where generated RSA key files will be stored
KEYS_DIR = "keys"

# ---------------------------------------------------------
# 1. KEY MANAGEMENT (GENERATION, SAVING & LOADING)
# ---------------------------------------------------------

def generate_and_save_keypairs():
    """Generates RSA key pairs for Doctor and Pharmacy if they don't exist."""
    os.makedirs(KEYS_DIR, exist_ok=True)
    
    entities = ["doctor", "pharmacy"]
    for entity in entities:
        priv_path = os.path.join(KEYS_DIR, f"{entity}_private.pem")
        pub_path = os.path.join(KEYS_DIR, f"{entity}_public.pem")

        # Generate keys only if they do not exist already
        if not os.path.exists(priv_path) or not os.path.exists(pub_path):
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            public_key = private_key.public_key()

            # Save Private Key in PEM format
            pem_private = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            with open(priv_path, "wb") as f:
                f.write(pem_private)

            # Save Public Key in PEM format
            pem_public = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            with open(pub_path, "wb") as f:
                f.write(pem_public)
            
            print(f"[Crypto Engine] Generated new keys for: {entity}")


def load_private_key(entity_name: str):
    """Loads private key for a given entity ('doctor' or 'pharmacy') from disk."""
    filepath = os.path.join(KEYS_DIR, f"{entity_name}_private.pem")
    with open(filepath, "rb") as key_file:
        return serialization.load_pem_private_key(key_file.read(), password=None)


def load_public_key(entity_name: str):
    """Loads public key for a given entity ('doctor' or 'pharmacy') from disk."""
    filepath = os.path.join(KEYS_DIR, f"{entity_name}_public.pem")
    with open(filepath, "rb") as key_file:
        return serialization.load_pem_public_key(key_file.read())


# ---------------------------------------------------------
# 2. HYBRID ENCRYPTION PIPELINE (DOCTOR SIDE)
# ---------------------------------------------------------

def encrypt_and_sign_prescription(prescription_dict: dict) -> dict:
    """
    Signs prescription with Doctor's Private Key, 
    encrypts data with AES-256, and encrypts AES Key with Pharmacy's Public Key.
    """
    # Load Doctor's Private Key (for signing) and Pharmacy's Public Key (for key wrapping)
    doctor_private_key = load_private_key("doctor")
    pharmacy_public_key = load_public_key("pharmacy")

    # Convert Python dictionary to JSON string bytes
    data_bytes = json.dumps(prescription_dict).encode('utf-8')

    # A. Digital Signature (SHA-256 + RSA)
    signature = doctor_private_key.sign(
        data_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # B. Generate Random AES-256 Key (32 bytes) & Initialization Vector (16 bytes)
    aes_key = os.urandom(32)
    iv = os.urandom(16)

    # C. Encrypt Payload using AES-CBC Mode
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    
    # Add PKCS7 padding to fit AES 16-byte block sizes
    pad_len = 16 - (len(data_bytes) % 16)
    padded_data = data_bytes + bytes([pad_len] * pad_len)
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # D. Encrypt AES Key using Pharmacy's RSA Public Key
    encrypted_aes_key = pharmacy_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Return as hex strings so they can be sent safely over network/API
    return {
        "ciphertext": ciphertext.hex(),
        "iv": iv.hex(),
        "encrypted_aes_key": encrypted_aes_key.hex(),
        "signature": signature.hex()
    }


# ---------------------------------------------------------
# 3. HYBRID DECRYPTION & VERIFICATION PIPELINE (PHARMACY SIDE)
# ---------------------------------------------------------

def decrypt_and_verify_prescription(encrypted_package: dict):
    """
    Decrypts AES Key with Pharmacy's Private Key, decrypts data with AES Key,
    and verifies signature using Doctor's Public Key.
    """
    # Load Pharmacy's Private Key (for key decryption) and Doctor's Public Key (for signature verification)
    pharmacy_private_key = load_private_key("pharmacy")
    doctor_public_key = load_public_key("doctor")

    # Convert hex strings back to raw binary bytes
    ciphertext = bytes.fromhex(encrypted_package["ciphertext"])
    iv = bytes.fromhex(encrypted_package["iv"])
    encrypted_aes_key = bytes.fromhex(encrypted_package["encrypted_aes_key"])
    signature = bytes.fromhex(encrypted_package["signature"])

    # A. Decrypt AES Key using Pharmacy's RSA Private Key
    aes_key = pharmacy_private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # B. Decrypt Prescription Payload using recovered AES Key
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Strip PKCS7 padding
    pad_len = padded_data[-1]
    data_bytes = padded_data[:-pad_len]

    # C. Verify Digital Signature using Doctor's RSA Public Key
    try:
        doctor_public_key.verify(
            signature,
            data_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        is_authentic = True
    except Exception:
        is_authentic = False

    # Convert bytes back to Python dictionary
    prescription_dict = json.loads(data_bytes.decode('utf-8'))
    return prescription_dict, is_authentic


# Auto-run key generator on script load
generate_and_save_keypairs()