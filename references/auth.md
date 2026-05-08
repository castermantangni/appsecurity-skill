# Auth, Sessions, JWT, OAuth2

## Mots de passe

### Hashing
```python
# Python — bcrypt
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)
```

```java
// Spring Security — BCrypt
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder(12); // cost factor 12 minimum
}
```

```js
// Node.js
import bcrypt from 'bcrypt'
const SALT_ROUNDS = 12

const hash = await bcrypt.hash(password, SALT_ROUNDS)
const match = await bcrypt.compare(inputPassword, hash)
```

**Règles :**
- Toujours bcrypt, argon2id, ou scrypt — jamais MD5, SHA1, SHA256 brut
- Cost factor bcrypt ≥ 12 (augmenter avec le temps pour rester à ~300ms)
- Limiter la taille max du mot de passe en entrée (ex: 72 chars pour bcrypt, sinon utiliser argon2)
- Ne jamais logguer un mot de passe, même hashé

### Reset de mot de passe
```python
import secrets
import hashlib
from datetime import datetime, timedelta

def generate_reset_token(user_id: int) -> str:
    token = secrets.token_urlsafe(32)  # 256 bits d'entropie
    # Stocker le HASH du token en base (pas le token lui-même)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires_at = datetime.utcnow() + timedelta(hours=1)
    store_reset_token(user_id, token_hash, expires_at)
    return token  # envoyer par email

def verify_reset_token(token: str) -> int | None:
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    record = get_reset_token(token_hash)
    if not record or record.expires_at < datetime.utcnow():
        return None
    invalidate_token(token_hash)  # usage unique
    return record.user_id
```

---

## Sessions

```js
// Express — session sécurisée
import session from 'express-session'
import connectPgSimple from 'connect-pg-simple'

app.use(session({
  store: new (connectPgSimple(session))({ pool }),
  secret: process.env.SESSION_SECRET,  // ≥ 32 chars aléatoires
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,   // inaccessible au JS
    secure: true,     // HTTPS only
    sameSite: 'strict',
    maxAge: 24 * 60 * 60 * 1000  // 24h
  }
}))
```

**Règles sessions :**
- Régénérer l'ID de session après login (prévention session fixation)
- Invalider la session côté serveur au logout (pas seulement supprimer le cookie)
- Timeout d'inactivité (ex: 30 min)
- Ne jamais mettre d'info sensible dans le cookie lui-même

```js
// Régénération après login — IMPORTANT
req.session.regenerate((err) => {
  req.session.userId = user.id
  res.redirect('/dashboard')
})
```

---

## JWT — JSON Web Tokens

### Ce qui va mal
```js
// ❌ Algorithme "none" — vulnérabilité classique
// Ne jamais accepter alg: none

// ❌ HS256 avec secret faible
const token = jwt.sign(payload, 'secret')

// ❌ Ne pas vérifier l'expiration
jwt.verify(token, secret, { ignoreExpiration: true })

// ❌ Stocker des données sensibles dans le payload (base64 ≠ chiffrement)
{ userId: 1, password: 'hash...', role: 'admin' }
```

### Bonne implémentation
```js
import jwt from 'jsonwebtoken'

const ACCESS_TOKEN_SECRET = process.env.ACCESS_TOKEN_SECRET  // ≥ 256 bits
const REFRESH_TOKEN_SECRET = process.env.REFRESH_TOKEN_SECRET

// Génération
function generateTokens(userId: string) {
  const accessToken = jwt.sign(
    { sub: userId, type: 'access' },
    ACCESS_TOKEN_SECRET,
    { expiresIn: '15m', algorithm: 'HS256' }
  )
  const refreshToken = jwt.sign(
    { sub: userId, type: 'refresh' },
    REFRESH_TOKEN_SECRET,
    { expiresIn: '7d', algorithm: 'HS256' }
  )
  return { accessToken, refreshToken }
}

// Vérification
function verifyAccessToken(token: string) {
  return jwt.verify(token, ACCESS_TOKEN_SECRET, {
    algorithms: ['HS256'],  // whitelist explicite
    complete: true
  })
}
```

### Où stocker les JWT
| Stockage | XSS | CSRF | Recommandé |
|---|---|---|---|
| localStorage | ❌ Vulnérable | ✅ OK | ❌ Non |
| Cookie httpOnly | ✅ OK | ⚠️ Besoin SameSite | ✅ Oui |
| Memory (React state) | ✅ OK | ✅ OK | ✅ Oui (access token court) |

**Pattern recommandé :** Access token en mémoire (15 min) + Refresh token en cookie httpOnly/secure/sameSite=strict.

### Révocation JWT
Les JWT sont stateless → difficile à révoquer. Solutions :
- Access token très court (15 min)
- Refresh token en DB avec possibilité d'invalidation
- Blacklist en cache Redis (pour accès token si nécessaire)

---

## OAuth2 / OIDC

### State parameter (CSRF sur OAuth)
```js
// ❌ Sans state
res.redirect(`https://provider.com/auth?client_id=...&redirect_uri=...`)

// ✅ Avec state aléatoire
import crypto from 'crypto'

const state = crypto.randomBytes(16).toString('hex')
req.session.oauthState = state

res.redirect(`https://provider.com/auth?client_id=...&state=${state}&redirect_uri=...`)

// Dans le callback
app.get('/callback', (req, res) => {
  if (req.query.state !== req.session.oauthState) {
    return res.status(403).send('Invalid state')
  }
  // ...
})
```

### PKCE (pour apps publiques — SPAs, mobile)
```js
// Génération du code_verifier et code_challenge
const codeVerifier = crypto.randomBytes(32).toString('base64url')
const codeChallenge = crypto
  .createHash('sha256')
  .update(codeVerifier)
  .digest('base64url')

// Dans la requête d'authorization
const authUrl = new URL('https://provider.com/auth')
authUrl.searchParams.set('code_challenge', codeChallenge)
authUrl.searchParams.set('code_challenge_method', 'S256')

// Dans l'échange de token
body.append('code_verifier', codeVerifier)
```

**Règles OAuth2 :**
- Toujours valider le `state`
- PKCE obligatoire pour apps publiques (pas de client_secret)
- Valider l'`iss`, l'`aud`, et l'`exp` du token ID (OIDC)
- Redirect URIs exactes (pas de wildcards)
- Utiliser des librairies éprouvées (pas réimplémenter à la main)

---

## Multi-Factor Authentication (MFA)

```python
# TOTP (Google Authenticator compatible) avec pyotp
import pyotp
import qrcode

def setup_mfa(user_id: int, email: str) -> dict:
    secret = pyotp.random_base32()
    # Stocker le secret chiffré en base
    store_mfa_secret(user_id, encrypt(secret))

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(email, issuer_name="MyApp")

    return {
        'secret': secret,  # montrer une fois pour backup
        'qr_uri': provisioning_uri
    }

def verify_mfa(user_id: int, code: str) -> bool:
    secret = decrypt(get_mfa_secret(user_id))
    totp = pyotp.TOTP(secret)
    # valid_window=1 tolère 30s de décalage
    return totp.verify(code, valid_window=1)
```

---

## Brute Force & Rate Limiting

```python
# FastAPI + slowapi
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)

@app.post("/auth/login")
@limiter.limit("5/minute")  # 5 tentatives par minute par IP
async def login(request: Request, credentials: LoginSchema):
    ...
```

```js
// Express + express-rate-limit
import rateLimit from 'express-rate-limit'

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 10,  // 10 tentatives
  message: { error: 'Too many login attempts' },
  standardHeaders: true,
  legacyHeaders: false,
})

app.post('/auth/login', loginLimiter, loginHandler)
```

**Considérations :**
- Rate limit par IP ET par compte (l'un ne suffit pas)
- Lockout temporaire progressif (pas permanent — risque de DoS)
- Captcha après N échecs
- Alerter l'utilisateur par email après X échecs
- Temps de réponse constant (éviter le timing attack sur "utilisateur existant vs inconnu")

```python
# ✅ Timing constant — toujours hasher même si user non trouvé
def login(email: str, password: str) -> User | None:
    user = get_user_by_email(email)
    # Hasher quand même pour éviter le timing difference
    dummy_hash = "$2b$12$invalidhash..."
    hash_to_check = user.password_hash if user else dummy_hash
    
    if not bcrypt.checkpw(password.encode(), hash_to_check.encode()):
        return None
    return user
```
