# 🔐 AppSec Skill — Sécurité Applicative pour Claude

Un skill Claude pour intégrer la sécurité applicative directement dans ton workflow de développement, que ce soit pour **écrire du code sécurisé** ou **auditer du code existant**.

## Couverture

| Domaine | Technologies |
|---|---|
| Web & API | REST, GraphQL, OWASP Top 10, XSS, CSRF, SQLi, SSRF |
| Auth & Sessions | JWT, OAuth2/OIDC, PKCE, MFA, bcrypt/argon2 |
| Cryptographie | AES-GCM, TLS, gestion des secrets, timing attacks |
| HTTP Hardening | CSP, CORS, cookies SameSite, headers de sécurité |
| Mobile | iOS (Keychain, pinning), Android (EncryptedSharedPreferences) |
| Desktop / CLI | Injection, permissions, Electron, fichiers temporaires |
| Stacks | JavaScript/TypeScript, Python (Django, FastAPI), Java/Kotlin (Spring) |

## Installation

### Option A — Télécharger le `.skill`

1. Télécharge [`appsec-skill.skill`](./appsec-skill.skill)
2. Dans Claude.ai → **Settings → Skills → Import**

### Option B — Cloner et importer

```bash
git clone https://github.com/TON_USERNAME/appsec-skill.git
```

Puis importer le fichier `appsec-skill.skill` dans Claude.ai.

## Utilisation

Le skill se déclenche automatiquement quand tu :

- Colles du code à reviewer
- Poses une question sur l'auth, les tokens, les sessions
- Implémentes un upload de fichier, une validation d'input, une requête DB
- Demandes "est-ce que c'est sécurisé ?" ou "comment faire X de façon sécurisée ?"
- Configures CORS, des cookies, des headers HTTP
- Stockes ou manipules des secrets, des clés, des mots de passe

### Exemple — Audit de code

> **Toi :** Peux-tu auditer cette fonction de login ?
> ```python
> def login(email, password):
>     user = db.execute(f"SELECT * FROM users WHERE email = '{email}'")
>     if user and user.password == password:
>         return generate_token(user.id)
> ```

> **Claude (avec le skill) :**
> ## Analyse de sécurité
> ### 🔴 Critique
> **SQL Injection** — L'email est concaténé directement dans la requête...
> **Comparaison en clair** — Le mot de passe n'est pas hashé...
> ### ✅ Code corrigé
> ```python
> ...
> ```

### Exemple — Guidance proactive

> **Toi :** Comment implémenter un reset de mot de passe ?

> **Claude (avec le skill) :** Voici une implémentation sécurisée avec token à usage unique, stocké hashé en base, expirant dans 1h...

## Structure du skill

```
appsec-skill/
├── SKILL.md                    # Fichier principal — checklists et comportement
├── appsec-skill.skill          # Fichier installable (archive)
└── references/
    ├── web-api.md              # OWASP Top 10, injections, XSS, CSRF, GraphQL, uploads
    ├── auth.md                 # Auth, sessions, JWT, OAuth2, MFA, brute force
    ├── crypto-secrets.md       # Cryptographie, secrets, TLS
    ├── http-hardening.md       # Headers, CORS, cookies, CSP, nginx
    ├── mobile.md               # iOS & Android — OWASP Mobile Top 10
    ├── desktop-cli.md          # Desktop, CLI, Electron
    └── lang-stacks.md          # Checklists JS/TS, Python, Java/Kotlin + outils CI
```

## Référentiels couverts

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST Password Guidelines (SP 800-63B)](https://pages.nist.gov/800-63-3/sp800-63b.html)

## Contribution

Les PR sont les bienvenues, notamment pour :
- Ajouter des stacks (Go, Rust, PHP...)
- Mettre à jour les recommandations suite à de nouvelles CVE
- Ajouter des exemples de code pour des frameworks spécifiques

## Licence

MIT
