# Ejercicio RSA — Plataforma de Transferencia de Documentos Legales

**Fecha de entrega:** 17 de marzo de 2026  
**Curso:** Cifrados — Universidad del Valle de Guatemala

---

## Descripción del proyecto

Sistema de cifrado híbrido para transferir documentos confidenciales entre oficinas de Guatemala City, Miami y Madrid. Implementa **RSA-OAEP** como mecanismo seguro de intercambio de clave y **AES-256-GCM** para el cifrado del documento real.

---

## Instrucciones de instalación

```bash
pip install pycryptodome
```

> **Nota:** Usar `pycryptodome`, **no** `pycrypto` (está deprecado y tiene vulnerabilidades).

---

## Estructura de archivos

```
Archivo (1)/
├── generar_claves.py   # Problema 2: genera par de claves RSA
├── rsa_OAEP.py         # Problema 3: cifrado RSA-OAEP
├── rsa_AES_GCM.py      # Problema 4: cifrado híbrido RSA + AES-256-GCM
├── private_key.pem     # (generado) clave privada, passphrase: lab04uvg
└── public_key.pem      # (generado) clave pública
```

---

## Ejemplos de ejecución

### Paso 1 — Generar claves RSA-3072

```bash
cd "Archivo (1)"
python generar_claves.py
```

Salida esperada:
```
[OK] Par de claves RSA-3072 generado.
     private_key.pem  → protegida con passphrase 'lab04uvg'
     public_key.pem   → sin protección
Claves generadas: private_key.pem y public_key.pem
```

### Paso 2 — Cifrado/Descifrado RSA-OAEP

```bash
python rsa_OAEP.py
```

Salida esperada:
```
Original  : b'El mensaje sera la clave secreta de AES'
Cifrado   : <hex>...
Descifrado: b'El mensaje sera la clave secreta de AES'
[OK] Cifrado y descifrado RSA-OAEP exitoso.

c1 == c2: False
Explicación: OAEP introduce un padding aleatorio (SEED)...
```

### Paso 3 — Cifrado híbrido RSA + AES-256-GCM

```bash
python rsa_AES_GCM.py
```

Salida esperada:
```
[OK] Par de claves RSA-2048 generado.
[OK] Texto corto cifrado y descifrado correctamente.
Archivo 1 MB: OK
```

---

## Respuestas a las preguntas de análisis

### Problema 1 — ¿Por qué no cifrar el documento directamente con RSA?

> **Pregunta:** *El sistema usa RSA como mecanismo de intercambio de clave, protegiendo una clave AES que cifra el documento real. ¿Por qué no cifrar el documento directamente con RSA?*

**Respuesta:**

Existen cuatro razones fundamentales por las que **no** se cifra el documento directamente con RSA:

#### 1. Limitación de tamaño (la más importante)
RSA **solo puede cifrar datos de tamaño menor al módulo**. Con RSA-2048 y padding OAEP-SHA256, el máximo de datos útiles es ≈ 190 bytes. Con RSA-3072 es ≈ 318 bytes. Un contrato legal puede tener decenas de kilobytes o megabytes — imposible cifrarlo directamente con RSA.

#### 2. Rendimiento computacional
RSA implica operaciones de exponenciación modular, que son **órdenes de magnitud más lentas** que AES. Cifrar 1 MB con RSA sería miles de veces más lento que con AES-256-GCM, lo cual es inaceptable en producción.

#### 3. Seguridad semántica — IND-CPA
RSA sin padding adecuado es determinista (el mismo plaintext siempre produce el mismo ciphertext), lo que permite ataques de texto cifrado elegido. AES-GCM con nonce aleatorio garantiza indistinguibilidad, autenticación e integridad del mensaje.

#### 4. Autenticación e integridad
AES-256-GCM incluye una etiqueta de autenticación (MAC) que verifica que el ciphertext no fue alterado en tránsito. RSA a secas no provee integridad del mensaje.

**Conclusión:** El cifrado híbrido combina lo mejor de ambos mundos:
- **RSA-OAEP** cifra de forma segura la clave AES (32 bytes, cabe perfectamente).
- **AES-256-GCM** cifra el documento completo de forma rápida, autenticada y segura.

Este es el mismo principio detrás de TLS 1.3, PGP y cualquier sistema moderno de cifrado.

---

### Pregunta bonus — ¿Por qué OAEP produce ciphertexts distintos para el mismo mensaje?

OAEP genera aleatoriamente un **SEED** en cada operación de cifrado. Este SEED se mezcla con el mensaje antes de la exponenciación RSA. Por eso `cifrar(m) ≠ cifrar(m)` aunque `m` y la clave sean idénticos. Esto se llama **seguridad IND-CPA** (indistinguibilidad bajo ataques de texto plano elegido).
