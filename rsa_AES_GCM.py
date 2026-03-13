"""
Cifrado híbrido: RSA-OAEP (intercambio de clave) + AES-256-GCM (cifrado del documento)

Formato del paquete cifrado (pkg):
  [2 bytes: longitud enc_aes_key (big-endian)]
  [enc_aes_key]        ← clave AES cifrada con RSA-OAEP
  [16 bytes: nonce]    ← nonce aleatorio para AES-GCM
  [16 bytes: tag]      ← tag de autenticación GCM
  [ciphertext]         ← documento cifrado con AES-256-GCM
"""

import os
import struct
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from generar_claves import generar_par_claves


def encrypt_document(document: bytes, recipient_public_key_pem: bytes) -> bytes:
    """
    Cifra 'document' con cifrado híbrido RSA-OAEP + AES-256-GCM.

    1. Genera una clave AES-256 aleatoria de 32 bytes.
    2. Cifra el documento con AES-256-GCM (nonce de 16 bytes).
    3. Cifra la clave AES con la clave pública RSA-OAEP.
    4. Empaqueta todo en un único blob de bytes.
    """
    # 1. Generar clave AES-256 aleatoria
    aes_key = os.urandom(32)

    # 2. Cifrar documento con AES-256-GCM
    nonce = os.urandom(16)
    cifrador_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cifrador_aes.encrypt_and_digest(document)

    # 3. Cifrar clave AES con RSA-OAEP
    clave_pub = RSA.import_key(recipient_public_key_pem)
    cifrador_rsa = PKCS1_OAEP.new(clave_pub, hashAlgo=SHA256)
    enc_aes_key = cifrador_rsa.encrypt(aes_key)

    # 4. Empaquetar: [2-byte len][enc_aes_key][nonce][tag][ciphertext]
    pkg = struct.pack(">H", len(enc_aes_key)) + enc_aes_key + nonce + tag + ciphertext
    return pkg


def decrypt_document(pkg: bytes, recipient_private_key_pem: bytes,
                     passphrase: str | None = None) -> bytes:
    """
    Descifra el paquete producido por encrypt_document.

    1. Extrae y descifra la clave AES con RSA-OAEP.
    2. Descifra (y verifica) el documento con AES-256-GCM.
    """
    # Desempaquetar
    enc_key_len = struct.unpack(">H", pkg[:2])[0]
    offset = 2
    enc_aes_key = pkg[offset: offset + enc_key_len];   offset += enc_key_len
    nonce       = pkg[offset: offset + 16];             offset += 16
    tag         = pkg[offset: offset + 16];             offset += 16
    ciphertext  = pkg[offset:]

    # 1. Descifrar clave AES con RSA-OAEP
    clave_priv = RSA.import_key(recipient_private_key_pem, passphrase=passphrase)
    descifrador_rsa = PKCS1_OAEP.new(clave_priv, hashAlgo=SHA256)
    aes_key = descifrador_rsa.decrypt(enc_aes_key)

    # 2. Descifrar y verificar con AES-256-GCM
    descifrador_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    document = descifrador_aes.decrypt_and_verify(ciphertext, tag)
    return document


if __name__ == '__main__':
    # Generar claves RSA-2048 para la prueba
    generar_par_claves(2048)

    with open("public_key.pem", "rb") as f: pub = f.read()
    with open("private_key.pem", "rb") as f: priv = f.read()

    # --- Prueba 1: Texto corto ---
    doc = b"Contrato de confidencialidad No. 2025-GT-001"
    pkg = encrypt_document(doc, pub)
    resultado = decrypt_document(pkg, priv, passphrase="lab04uvg")
    assert resultado == doc, "¡Error en prueba 1!"
    print("[OK] Texto corto cifrado y descifrado correctamente.")

    # --- Prueba 2: Archivo de 1 MB (simula un contrato real) ---
    doc_grande = os.urandom(1024 * 1024)
    pkg2 = encrypt_document(doc_grande, pub)
    assert decrypt_document(pkg2, priv, passphrase="lab04uvg") == doc_grande
    print("Archivo 1 MB: OK")
