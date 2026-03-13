from Crypto.PublicKey import RSA


def generar_par_claves(bits: int = 3072):
    """
    Genera un par de claves RSA de 'bits' bits.
    Exporta:
      - private_key.pem  (protegida con passphrase "lab04uvg")
      - public_key.pem   (sin protección)
    """
    # Generar el par de claves RSA
    clave = RSA.generate(bits)

    # Exportar clave privada cifrada con AES-256-CBC usando la passphrase
    private_pem = clave.export_key(
        format="PEM",
        passphrase="lab04uvg",
        pkcs=8,
        protection="scryptAndAES256-CBC",
    )

    # Exportar clave pública (sin protección)
    public_pem = clave.publickey().export_key(format="PEM")

    # Guardar en disco
    with open("private_key.pem", "wb") as f:
        f.write(private_pem)

    with open("public_key.pem", "wb") as f:
        f.write(public_pem)

    print(f"[OK] Par de claves RSA-{bits} generado.")
    print("     private_key.pem  → protegida con passphrase 'lab04uvg'")
    print("     public_key.pem   → sin protección")

    return clave


if __name__ == '__main__':
    generar_par_claves(3072)
    print("Claves generadas: private_key.pem y public_key.pem")