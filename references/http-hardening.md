# HTTP Hardening — Headers, CORS, Cookies, CSP

## Headers de sécurité essentiels

```js
// Express — avec Helmet (recommandé)
import helmet from 'helmet'

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'nonce-{NONCE}'"],  // pas de 'unsafe-inline'
      styleSrc: ["'self'", "'unsafe-inline'"],    // assouplir si nécessaire
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      mediaSrc: ["'self'"],
      frameSrc: ["'none'"],
    }
  },
  hsts: {
    maxAge: 63072000,  // 2 ans
    includeSubDomains: true,
    preload: true
  }
}))
```

```python
# FastAPI — middleware custom
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '0'  # désactiver le vieux filtre XSS bugué
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains'
        return response

app.add_middleware(SecurityHeadersMiddleware)
```

### Référence des headers

| Header | Valeur recommandée | But |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | Force HTTPS |
| `X-Content-Type-Options` | `nosniff` | Empêche MIME sniffing |
| `X-Frame-Options` | `DENY` ou `SAMEORIGIN` | Empêche clickjacking |
| `Content-Security-Policy` | Voir ci-dessous | Prévient XSS |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Protège les URLs |
| `Permissions-Policy` | `geolocation=(), ...` | Contrôle les APIs navigateur |
| `X-XSS-Protection` | `0` | Désactiver le vieux filtre (vulnérable) |

**Headers à NE PAS exposer :**
- `X-Powered-By` (révèle la techno) → supprimer avec `app.disable('x-powered-by')`
- `Server` (révèle la version) → supprimer dans nginx/apache
- Stack traces dans les réponses d'erreur

---

## CORS

```js
// Express — configuration stricte
import cors from 'cors'

const ALLOWED_ORIGINS = [
  'https://myapp.com',
  'https://www.myapp.com',
  // En dev seulement :
  ...(process.env.NODE_ENV === 'development' ? ['http://localhost:3000'] : [])
]

app.use(cors({
  origin: (origin, callback) => {
    // Autoriser les requêtes sans origin (curl, Postman) uniquement si intentionnel
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      callback(null, true)
    } else {
      callback(new Error(`CORS: origin ${origin} not allowed`))
    }
  },
  credentials: true,        // si cookies nécessaires
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400             // cache preflight 24h
}))
```

```python
# FastAPI
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://myapp.com"],  # JAMAIS ["*"] avec credentials=True
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)
```

**Pièges CORS :**
- `allow_origins=["*"]` + `allow_credentials=True` → invalide et dangereux (les navigateurs refusent)
- Réfléchir l'origin depuis la requête sans validation → dangereux
- CORS ne remplace pas l'authentification — il protège les navigateurs, pas les appels server-to-server

---

## Cookies

```js
// Configuration complète d'un cookie sécurisé
res.cookie('session_id', sessionToken, {
  httpOnly: true,     // inaccessible au JS (prévient vol via XSS)
  secure: true,       // HTTPS uniquement
  sameSite: 'strict', // ou 'lax' selon le besoin (prévient CSRF)
  maxAge: 24 * 60 * 60 * 1000,  // 24h en ms
  path: '/',
  domain: '.myapp.com'  // seulement si nécessaire pour sous-domaines
})
```

### SameSite — Choisir la bonne valeur

| Valeur | Comportement | Cas d'usage |
|---|---|---|
| `strict` | Cookie jamais envoyé depuis un autre site | Sessions, données sensibles |
| `lax` | Envoyé pour navigation top-level (lien cliqué) | OK pour la plupart des cas |
| `none` | Toujours envoyé (doit avoir `Secure`) | Iframes, widgets embarqués |

```python
# Django — settings.py
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True   # True en production
SESSION_COOKIE_SAMESITE = 'Strict'
CSRF_COOKIE_HTTPONLY = False   # doit être lisible par JS pour les SPAs
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_SAMESITE = 'Strict'
```

---

## Content Security Policy (CSP) — Guide pratique

La CSP est puissante mais complexe à configurer. Une mauvaise CSP peut casser l'app.

### Démarche recommandée
1. Commencer en mode **report-only** pour détecter les violations sans bloquer
2. Analyser les rapports
3. Affiner puis passer en mode blocage

```html
<!-- Mode report-only (ne bloque pas, log seulement) -->
<meta http-equiv="Content-Security-Policy-Report-Only"
      content="default-src 'self'; script-src 'self'; report-uri /csp-report">
```

### CSP de base pour une SPA React
```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' 'nonce-RANDOM_NONCE';
  style-src 'self' 'unsafe-inline';
  img-src 'self' data: https:;
  font-src 'self' https://fonts.gstatic.com;
  connect-src 'self' https://api.myapp.com;
  object-src 'none';
  base-uri 'self';
  form-action 'self';
  frame-ancestors 'none';
```

**À éviter absolument dans CSP :**
- `unsafe-eval` → permet l'exécution de strings comme code JS
- `unsafe-inline` pour les scripts → annule la protection XSS
- `*` en `script-src`

### Nonce pour scripts inline inévitables
```python
# FastAPI — générer un nonce par requête
import secrets

@app.middleware("http")
async def add_csp(request: Request, call_next):
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    response.headers['Content-Security-Policy'] = (
        f"script-src 'self' 'nonce-{nonce}'; ..."
    )
    return response
```

---

## Nginx — Configuration complète sécurisée

```nginx
server {
    listen 443 ssl http2;
    server_name myapp.com;

    # TLS
    ssl_certificate /etc/letsencrypt/live/myapp.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/myapp.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    # Headers de sécurité
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # Masquer la version
    server_tokens off;

    # Limiter les méthodes HTTP
    if ($request_method !~ ^(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS)$) {
        return 405;
    }

    # Taille max des requêtes
    client_max_body_size 10M;

    location / {
        proxy_pass http://localhost:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

# Redirection HTTP → HTTPS
server {
    listen 80;
    return 301 https://$host$request_uri;
}
```
