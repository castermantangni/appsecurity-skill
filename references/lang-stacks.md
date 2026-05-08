# Checklists par Stack

## JavaScript / TypeScript (Node.js, React)

### Node.js / Express
```js
// ✅ Template de base sécurisé
import express from 'express'
import helmet from 'helmet'
import rateLimit from 'express-rate-limit'
import cors from 'cors'
import { body, validationResult } from 'express-validator'

const app = express()

// Sécurité des headers
app.use(helmet())

// Désactiver la signature du serveur
app.disable('x-powered-by')

// Body parser avec limite de taille
app.use(express.json({ limit: '10mb' }))
app.use(express.urlencoded({ extended: true, limit: '10mb' }))

// Rate limiting global
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }))

// CORS
app.use(cors({ origin: process.env.ALLOWED_ORIGIN, credentials: true }))

// Validation des inputs avec express-validator
app.post('/users', [
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 8 }).trim(),
  body('name').escape().trim()  // échappe les caractères HTML
], (req, res) => {
  const errors = validationResult(req)
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() })
  }
  // ...
})
```

### Checklist Node.js
- [ ] `npm audit` — aucune vulnérabilité critique/haute non adressée
- [ ] Pas de `eval()`, `new Function()`, `vm.runInNewContext()` avec données utilisateur
- [ ] `require()` dynamique uniquement avec des chemins statiques
- [ ] Variables d'env via `dotenv` (non commité) ou gestionnaire de secrets
- [ ] `process.env.NODE_ENV === 'production'` en prod (pas de stack traces exposées)
- [ ] Pas de `--inspect` en production
- [ ] Timeout sur toutes les requêtes HTTP sortantes
- [ ] Gestion des `unhandledRejection` et `uncaughtException`

### React / Frontend
```tsx
// ❌ Risque XSS
<div dangerouslySetInnerHTML={{ __html: userContent }} />
function Component() { return eval(someExpression) }

// ✅
<div>{userContent}</div>  // React encode automatiquement

// ✅ Si HTML nécessaire
import DOMPurify from 'dompurify'
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userContent) }} />
```

- [ ] Jamais de secrets dans le code frontend (tout est visible dans les DevTools)
- [ ] `.env` variables React préfixées `REACT_APP_` ou `VITE_` — ne mettre que des valeurs publiques
- [ ] Dépendances auditées (`npm audit`)
- [ ] Subresource Integrity (SRI) pour les CDN externes
- [ ] CSP configurée côté serveur

---

## Python (Django, FastAPI)

### Django
```python
# settings.py — checklist production

DEBUG = False  # JAMAIS True en production

ALLOWED_HOSTS = ['myapp.com', 'www.myapp.com']

# Sécurité HTTPS
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 63072000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

# Cookies sécurisés
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Strict'
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_SAMESITE = 'Strict'

# Headers
X_FRAME_OPTIONS = 'DENY'
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True  # Deprecated mais inoffensif

# Clé secrète
SECRET_KEY = os.environ['DJANGO_SECRET_KEY']  # jamais en dur

# Mots de passe
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
     'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',  # ou BCryptSHA256PasswordHasher
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher',
]
```

```python
# Django ORM — toujours préféré aux requêtes raw
# ✅
User.objects.filter(email=email, is_active=True)

# ⚠️ Raw SQL — uniquement si nécessaire, paramétré obligatoirement
from django.db import connection
with connection.cursor() as cursor:
    cursor.execute("SELECT * FROM users WHERE email = %s", [email])
```

### FastAPI
```python
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr, validator

app = FastAPI(
    docs_url=None,  # désactiver Swagger en production
    redoc_url=None,
    openapi_url=None
)

# Validation via Pydantic — clé de la sécurité FastAPI
class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: str

    @validator('password')
    def password_strength(cls, v):
        if len(v) < 12:
            raise ValueError('Password must be at least 12 characters')
        return v

    @validator('name')
    def name_clean(cls, v):
        # Supprimer les caractères dangereux
        return v.strip()[:100]

# Dépendance d'authentification
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = verify_access_token(token)
        user_id = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    return get_user(user_id)
```

### Checklist Python
- [ ] `pip-audit` ou `safety check` dans la CI
- [ ] `bandit` pour l'analyse statique de sécurité (`pip install bandit && bandit -r .`)
- [ ] Pas de `pickle` avec des données non fiables
- [ ] Pas de `yaml.load()` → utiliser `yaml.safe_load()`
- [ ] Pas de `subprocess` avec `shell=True` et données utilisateur
- [ ] Pas de `eval()` ou `exec()` avec données utilisateur
- [ ] Fichiers uploadés traités hors du webroot

---

## Java / Kotlin (Spring)

### Spring Boot — Configuration sécurisée
```yaml
# application.yml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://auth.myapp.com

server:
  error:
    include-stacktrace: never   # ne jamais exposer les stack traces
    include-message: never
  servlet:
    session:
      cookie:
        http-only: true
        secure: true
        same-site: strict

management:
  endpoints:
    web:
      exposure:
        include: health,info   # pas 'env', 'beans', 'mappings' en prod
  endpoint:
    health:
      show-details: never
```

```java
// Spring Security — configuration basique
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(csrf -> csrf
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/public/**").permitAll()
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated())
            .headers(headers -> headers
                .frameOptions(frame -> frame.deny())
                .contentTypeOptions(Customizer.withDefaults())
                .httpStrictTransportSecurity(hsts -> hsts
                    .maxAgeInSeconds(63072000)
                    .includeSubDomains(true)))
            .build();
    }
}
```

### JPQL / JPA — Prévention injection
```java
// ❌ Injection JPQL
String jpql = "FROM User u WHERE u.email = '" + email + "'";
entityManager.createQuery(jpql).getResultList();

// ✅ Paramétré
TypedQuery<User> query = entityManager.createQuery(
    "FROM User u WHERE u.email = :email", User.class);
query.setParameter("email", email);

// ✅ Spring Data JPA (encore mieux)
Optional<User> findByEmail(String email);
```

### Kotlin — Spécificités
```kotlin
// Kotlin — null safety protège contre certains bugs mais pas contre l'injection
// Toujours utiliser les opérateurs ? et !! avec précaution pour les inputs externes

// ✅ Validation avec Bean Validation
data class UserRequest(
    @field:Email
    val email: String,
    
    @field:Size(min = 12, max = 128)
    val password: String,
    
    @field:Pattern(regexp = "^[a-zA-Z0-9 ]{1,100}$")
    val name: String
)
```

### Checklist Java/Kotlin
- [ ] `mvn dependency-check:check` ou `gradle dependencyCheckAnalyze` dans la CI
- [ ] Actuator endpoints protégés en production
- [ ] Logs sans données sensibles (attention aux entity `toString()` qui loggue les champs)
- [ ] Désérialisation JSON avec des classes précises (pas `Object.class`)
- [ ] Pas de réflexion sur des classes contrôlées par l'utilisateur
- [ ] Spring Security configuré explicitement (pas de defaults)
- [ ] Secrets dans `application.yml` via des variables d'env : `${SECRET_KEY}`

---

## Outils d'analyse statique à intégrer en CI

| Langage | Outil | Installation |
|---|---|---|
| JavaScript/TS | ESLint + `eslint-plugin-security` | `npm install -D eslint-plugin-security` |
| Python | Bandit | `pip install bandit` |
| Python | Semgrep | `pip install semgrep` |
| Java | SpotBugs + FindSecBugs | Plugin Maven/Gradle |
| Java/Kotlin | Semgrep | `semgrep --config=p/java` |
| Multi | Semgrep | `semgrep --config=p/owasp-top-ten` |
| Deps | OWASP Dependency Check | Maven/Gradle plugin |
| Secrets | Gitleaks | `gitleaks detect` |
| Secrets | TruffleHog | `trufflehog git .` |

```bash
# Exemple de pipeline CI minimal (GitHub Actions)
- name: Security scan
  run: |
    npm audit --audit-level=high
    npx semgrep --config=p/javascript --error
    npx gitleaks detect --source . --verbose
```
