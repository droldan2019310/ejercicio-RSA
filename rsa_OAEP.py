from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256


def cifrar_con_rsa(mensaje: bytes, public_key_pem: bytes) -> bytes:
    """
    Cifra 'mensaje' usando RSA-OAEP con SHA-256.
    Recibe la clave pública en formato PEM.
    Retorna el ciphertext como bytes.
    """
    clave_pub = RSA.import_key(public_key_pem)
    cifrador = PKCS1_OAEP.new(clave_pub, hashAlgo=SHA256)
    return cifrador.encrypt(mensaje)


def descifrar_con_rsa(cifrado: bytes, private_key_pem: bytes,
                      passphrase: str | None = None) -> bytes:
    """
    Descifra 'cifrado' usando la clave privada RSA y OAEP con SHA-256.
    Si la clave privada está protegida, pasar el passphrase.
    Retorna el mensaje original como bytes.
    """
    clave_priv = RSA.import_key(private_key_pem, passphrase=passphrase)
    descifrador = PKCS1_OAEP.new(clave_priv, hashAlgo=SHA256)
    return descifrador.decrypt(cifrado)


if __name__ == '__main__':
    # Cargar claves generadas en el ejercicio anterior
    with open("public_key.pem", "rb") as f:
        pub = f.read()
    with open("private_key.pem", "rb") as f:
        priv = f.read()

    mensaje_original = b"El mensaje sera la clave secreta de AES"
    cifrado   = cifrar_con_rsa(mensaje_original, pub)
    descifrado = descifrar_con_rsa(cifrado, priv, passphrase="lab04uvg")

    print(f"Original  : {mensaje_original}")
    print(f"Cifrado   : {cifrado.hex()[:64]}...")  # primeros 64 chars hex
    print(f"Descifrado: {descifrado}")
    assert mensaje_original == descifrado, "¡Error: el mensaje no coincide!"
    print("[OK] Cifrado y descifrado RSA-OAEP exitoso.\n")

    # Pregunta: ¿Por qué cifrar el mismo mensaje dos veces produce
    # resultados distintos? Demuéstralo y explica qué propiedad de OAEP lo causa.
    c1 = cifrar_con_rsa(mensaje_original, pub)
    c2 = cifrar_con_rsa(mensaje_original, pub)
    print(f"c1 == c2: {c1 == c2}")   # Esperado: False
    print(
        "\nExplicación: OAEP introduce un padding aleatorio (SEED) antes de cifrar.\n"
        "Cada invocación genera un SEED distinto, por lo que el ciphertext cambia\n"
        "aunque el mensaje y la clave sean idénticos. Esta propiedad se llama\n"
        "IND-CPA (indistinguibilidad bajo ataques de texto cifrado elegido).\n"
        "El descifrado sigue funcionando porque el SEED va embebido en el ciphertext."
    )