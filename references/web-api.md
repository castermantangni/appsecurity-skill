# Vulnérabilités Web & API

## OWASP Top 10 (2021) — Résumé actionnable

### A01 — Broken Access Control
La vulnérabilité la plus fréquente. Se produit quand les vérifications d'autorisation manquent ou sont bypassables.

**Patterns dangereux :**
```js
// ❌ L'utilisateur contrôle l'ID — IDOR (Insecure Direct Object Reference)
app.get('/api/orders/:id', (req, res) => {
  db.query('SELECT * FROM orders WHERE id = ?', [req.params.id])
})

// ✅ Toujours scoper par l'utilisateur authentifié
app.get('/api/orders/:id', requireAuth, (req, res) => {
  db.query('SELECT * FROM orders WHERE id = ? AND user_id = ?',
    [req.params.id, req.user.id])
})
```

**Vérifications :**
- Chaque endpoint vérifie à la fois l'authentification ET l'autorisation
- Les IDs prévisibles (auto-increment) → préférer des UUIDs
- Les ressources admin sont protégées par un check de rôle, pas seulement par l'URL

---

### A02 — Cryptographic Failures
Données sensibles exposées à cause d'un chiffrement faible ou absent.

Voir `references/crypto-secrets.md` pour les détails complets.

**Red flags immédiats :**
- MD5 ou SHA1 pour les mots de passe → utiliser bcrypt/argon2
- Données sensibles en HTTP (pas HTTPS)
- Mots de passe ou clés dans les logs
- AES-ECB → utiliser AES-GCM ou AES-CBC avec HMAC

---

### A03 — Injection

#### SQL Injection
```python
# ❌ Dangereux
query = f"SELECT * FROM users WHERE email = '{email}'"

# ✅ Paramétré (Django ORM)
User.objects.filter(email=email)

# ✅ Paramétré (raw SQL si nécessaire)
cursor.execute("SELECT * FROM users WHERE email = %s", [email])
```

```java
// ❌ Dangereux
String query = "SELECT * FROM users WHERE email = '" + email + "'";

// ✅ PreparedStatement
PreparedStatement stmt = conn.prepareStatement(
    "SELECT * FROM users WHERE email = ?");
stmt.setString(1, email);
```

#### NoSQL Injection (MongoDB)
```js
// ❌ Dangereux — l'utilisateur peut passer un objet {"$gt": ""}
db.users.find({ email: req.body.email })

// ✅ Valider/caster les entrées
const email = String(req.body.email) // force string
db.users.find({ email: email })
```

#### Command Injection
```python
# ❌ Dangereux
import subprocess
subprocess.run(f"convert {filename} output.pdf", shell=True)

# ✅ Passer les arguments séparément, jamais shell=True
subprocess.run(["convert", filename, "output.pdf"], shell=False)
```

#### LDAP Injection, XPath Injection
Même principe : ne jamais concaténer d'entrée utilisateur dans une requête. Utiliser toujours des APIs paramétrées.

---

### A04 — Insecure Design
Problèmes de conception plutôt que d'implémentation.

**Exemples typiques :**
- Reset de mot de passe par question secrète (devinable)
- Rate limiting absent sur le login → brute force possible
- Logique métier contournable côté client
- Emails de confirmation non vérifiés

---

### A05 — Security Misconfiguration

```js
// ❌ Headers par défaut Express — expose des infos
app.use(express.json())

// ✅ Helmet.js pour les headers de sécurité
import helmet from 'helmet'
app.use(helmet())
```

**Checklist :**
- Mode debug désactivé en production
- Stack traces non exposées aux clients
- Comptes par défaut / mots de passe par défaut changés
- Permissions de fichiers restrictives
- Répertoires de listing désactivés (nginx `autoindex off`)

---

### A06 — Vulnerable & Outdated Components
```bash
# Audit régulier
npm audit
pip-audit  # ou safety check
mvn dependency-check:check
```
Intégrer dans la CI/CD. Configurer Dependabot ou Renovate.

---

### A07 — Identification & Authentication Failures
Voir `references/auth.md` pour les détails complets.

---

### A08 — Software & Data Integrity Failures
- Vérifier les signatures des packages (npm provenance, pip hashes)
- Pipelines CI/CD protégés (pas d'exécution de code arbitraire depuis les PRs)
- Désérialisation : ne jamais désérialiser des données non fiables sans validation de schéma

```python
# ❌ Dangereux — pickle exécute du code arbitraire
import pickle
data = pickle.loads(user_input)

# ✅ Utiliser JSON ou un format safe avec schéma
import json
data = json.loads(user_input)  # + validation Pydantic/marshmallow
```

---

### A09 — Logging & Monitoring Failures
```js
// ❌ Trop peu
logger.info('Login attempt')

// ❌ Trop (PII dans les logs)
logger.info(`Login attempt for ${email} with password ${password}`)

// ✅ Juste ce qu'il faut pour forensics
logger.info('Login attempt', {
  userId: user?.id,
  ip: req.ip,
  userAgent: req.headers['user-agent'],
  success: false,
  reason: 'invalid_password'  // jamais le mdp, jamais le token
})
```

---

### A10 — SSRF (Server-Side Request Forgery)
```python
# ❌ L'utilisateur contrôle l'URL
import requests
response = requests.get(user_provided_url)

# ✅ Allowlist des domaines autorisés
from urllib.parse import urlparse

ALLOWED_DOMAINS = {'api.trusted.com', 'cdn.myapp.com'}

def safe_fetch(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_DOMAINS:
        raise ValueError("Domain not allowed")
    if parsed.scheme not in ('http', 'https'):
        raise ValueError("Scheme not allowed")
    # Bloquer les IPs privées (169.254.x.x, 10.x.x.x, 192.168.x.x, 127.x.x.x)
    return requests.get(url, timeout=5)
```

---

## XSS (Cross-Site Scripting)

### Reflected & Stored XSS
```jsx
// ❌ React — dangereux
<div dangerouslySetInnerHTML={{ __html: userContent }} />

// ✅ React encode automatiquement (utiliser simplement)
<div>{userContent}</div>

// Si tu dois afficher du HTML, sanitize d'abord
import DOMPurify from 'dompurify'
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userContent) }} />
```

```python
# Django — l'auto-escape est actif par défaut dans les templates
# ❌ Désactiver l'escape
{{ user_content | safe }}

# ✅ Laisser l'auto-escape (défaut)
{{ user_content }}
```

### DOM-based XSS
```js
// ❌ Injecter dans le DOM via innerHTML
document.getElementById('output').innerHTML = location.hash

// ✅ Utiliser textContent
document.getElementById('output').textContent = location.hash
```

---

## CSRF (Cross-Site Request Forgery)

```python
# Django — protection CSRF activée par défaut
# Ne jamais mettre @csrf_exempt sauf cas très spécifiques et documentés

# FastAPI — pour les endpoints de mutation, vérifier l'origine
from fastapi import Request

def verify_csrf(request: Request):
    origin = request.headers.get('origin')
    if origin and origin not in ALLOWED_ORIGINS:
        raise HTTPException(403)
```

```js
// Cookies SameSite=Strict ou Lax pour prévenir le CSRF
res.cookie('session', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'strict'  // ou 'lax'
})
```

---

## GraphQL — Vulnérabilités spécifiques

```js
// ❌ Pas de limite de profondeur → DoS par requête profonde
// ✅ Limiter la profondeur et la complexité
import depthLimit from 'graphql-depth-limit'
import { createComplexityRule } from 'graphql-query-complexity'

const server = new ApolloServer({
  validationRules: [
    depthLimit(5),
    createComplexityRule({ maximumComplexity: 1000 })
  ]
})
```

**Checklist GraphQL :**
- Introspection désactivée en production
- Field-level authorization (pas seulement resolver-level)
- Batching limité
- Pas d'exposition d'erreurs internes

---

## Upload de fichiers

```python
import magic  # python-magic
import os

ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png', 'image/webp', 'application/pdf'}
MAX_SIZE = 10 * 1024 * 1024  # 10 MB

def validate_upload(file_bytes: bytes, filename: str) -> str:
    # 1. Vérifier la taille
    if len(file_bytes) > MAX_SIZE:
        raise ValueError("File too large")

    # 2. Vérifier le MIME type RÉEL (pas le Content-Type du client)
    mime = magic.from_buffer(file_bytes, mime=True)
    if mime not in ALLOWED_MIME_TYPES:
        raise ValueError(f"File type not allowed: {mime}")

    # 3. Sanitizer le nom de fichier
    safe_name = os.path.basename(filename)  # supprime les path traversal
    safe_name = ''.join(c for c in safe_name if c.isalnum() or c in '._-')

    # 4. Stocker hors du webroot, avec un nom généré
    import uuid
    storage_name = f"{uuid.uuid4()}.{safe_name.rsplit('.', 1)[-1]}"

    return storage_name
```
