# Cryptographie & Secrets

## Algorithmes — Ce qui est OK vs déprécié

| Usage | ✅ Recommandé | ⚠️ Acceptable | ❌ Déprécié |
|---|---|---|---|
| Hash mots de passe | argon2id, bcrypt (cost≥12) | scrypt | MD5, SHA1, SHA256 brut |
| Hash intégrité | SHA-256, SHA-3 | — | MD5, SHA1 |
| Chiffrement symétrique | AES-256-GCM, ChaCha20-Poly1305 | AES-256-CBC+HMAC | DES, 3DES, AES-ECB |
| Chiffrement asymétrique | RSA-2048+, ECDSA P-256 | — | RSA-1024, DSA |
| Signature JWT | RS256, ES256, HS256 (secret fort) | — | alg: none, HS256 faible |
| TLS | TLS 1.3 | TLS 1.2 | TLS 1.0/1.1, SSL |
| Aléatoire | CSPRNG (secrets, os.urandom) | — | Math.random(), random.random() |

---

## Chiffrement symétrique

```python
# Python — AES-GCM avec cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """key doit être 32 bytes (256 bits) — généré avec os.urandom(32)"""
    nonce = os.urandom(12)  # 96 bits, unique par message
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext  # stocker nonce + ciphertext ensemble

def decrypt(data: bytes, key: bytes) -> bytes:
    nonce, ciphertext = data[:12], data[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
    # Lève une InvalidTag exception si le message est altéré
```

```java
// Java — AES-GCM
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public byte[] encrypt(byte[] plaintext, byte[] key) throws Exception {
    byte[] iv = new byte[12];
    new SecureRandom().nextBytes(iv);

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, iv));

    byte[] ciphertext = cipher.doFinal(plaintext);
    byte[] result = new byte[iv.length + ciphertext.length];
    System.arraycopy(iv, 0, result, 0, iv.length);
    System.arraycopy(ciphertext, 0, result, iv.length, ciphertext.length);
    return result;
}
```

**Règles :**
- Ne JAMAIS réutiliser un nonce avec la même clé (AES-GCM) — catastrophique pour la sécurité
- Ne pas implémenter de crypto custom — utiliser des libs éprouvées
- GCM fournit authentification + chiffrement — ne pas rajouter un HMAC séparé

---

## Génération de nombres aléatoires

```python
# ❌ Dangereux — prévisible
import random
token = random.randint(100000, 999999)

# ✅ CSPRNG
import secrets
token = secrets.randbelow(900000) + 100000  # 6 chiffres
api_key = secrets.token_urlsafe(32)  # 256 bits
reset_token = secrets.token_hex(32)
```

```js
// ❌ Dangereux
const token = Math.random().toString(36)

// ✅
import crypto from 'crypto'
const token = crypto.randomBytes(32).toString('hex')
const uuid = crypto.randomUUID()
```

---

## Gestion des secrets

### Règles absolues
- **Jamais** de secrets dans le code source (même en dev)
- **Jamais** de secrets dans les variables d'environnement committées (`.env` en `.gitignore`)
- **Jamais** de secrets dans les logs
- **Jamais** de secrets dans les URLs (query params, path)
- **Toujours** rotater les secrets compromis immédiatement

### .env et gitignore
```bash
# .gitignore
.env
.env.local
.env.*.local
*.pem
*.key
secrets/
```

```bash
# .env.example (committer celui-ci, pas .env)
DATABASE_URL=postgresql://user:password@localhost/dbname
JWT_SECRET=your-secret-here
AWS_ACCESS_KEY_ID=your-key-here
```

### Solutions de gestion des secrets

**Développement local :**
```bash
# direnv — charge les variables selon le dossier
# .envrc (non commité)
export DATABASE_URL="postgresql://..."
```

**Production — par ordre de préférence :**

1. **AWS Secrets Manager / GCP Secret Manager / Azure Key Vault**
```python
import boto3

def get_secret(secret_name: str) -> str:
    client = boto3.client('secretsmanager')
    response = client.get_secret_value(SecretId=secret_name)
    return response['SecretString']

DB_PASSWORD = get_secret('prod/myapp/db-password')
```

2. **HashiCorp Vault**
```python
import hvac

client = hvac.Client(url='https://vault.mycompany.com')
secret = client.secrets.kv.read_secret_version(path='myapp/db')
DB_PASSWORD = secret['data']['data']['password']
```

3. **Variables d'environnement du système** (CI/CD secrets, Kubernetes secrets)

### Rotation des clés
- Concevoir les systèmes pour que la rotation soit possible sans downtime
- Documenter la procédure de rotation
- Préférer des secrets avec TTL (rotation automatique)
- Logger les accès aux secrets (audit trail)

---

## TLS / HTTPS

```python
# FastAPI — ne jamais désactiver la vérification SSL
import httpx

# ❌
response = httpx.get(url, verify=False)

# ✅
response = httpx.get(url, verify=True)  # défaut

# Pour dev avec certificat self-signed : utiliser le certificat CA, pas désactiver la vérif
response = httpx.get(url, verify='/path/to/ca-cert.pem')
```

```java
// Spring — configuration TLS
# application.yml
server:
  ssl:
    enabled: true
    key-store: classpath:keystore.p12
    key-store-password: ${SSL_KEYSTORE_PASSWORD}
    key-store-type: PKCS12
    protocol: TLS
    enabled-protocols: TLSv1.3,TLSv1.2
```

**Configuration nginx minimale sécurisée :**
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:...;
ssl_prefer_server_ciphers off;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
add_header Strict-Transport-Security "max-age=63072000" always;
```

---

## Comparaison de secrets (timing-safe)

```python
# ❌ Vulnérable aux timing attacks
if user_token == stored_token:
    ...

# ✅ Comparaison en temps constant
import hmac
if hmac.compare_digest(user_token.encode(), stored_token.encode()):
    ...
```

```java
// Java
import java.security.MessageDigest;
if (MessageDigest.isEqual(userToken.getBytes(), storedToken.getBytes())) { ... }
```

```js
// Node.js
import crypto from 'crypto'
const isValid = crypto.timingSafeEqual(
  Buffer.from(userToken),
  Buffer.from(storedToken)
)
```
