# Sécurité Desktop & CLI

## Gestion des arguments et des entrées

### Injection via les arguments CLI
```python
# ❌ Construire une commande shell depuis les args utilisateur
import subprocess, sys
filename = sys.argv[1]
subprocess.run(f"process {filename}", shell=True)  # injection si filename = "; rm -rf /"

# ✅ Passer les args séparément, sans shell=True
subprocess.run(["process", filename], shell=False)

# ✅ Valider et normaliser les chemins
from pathlib import Path

def safe_path(user_input: str, base_dir: Path) -> Path:
    """Confine le chemin au répertoire de base — empêche le path traversal"""
    target = (base_dir / user_input).resolve()
    if not target.is_relative_to(base_dir.resolve()):
        raise ValueError(f"Path traversal detected: {user_input}")
    return target
```

```java
// Java — ProcessBuilder vs Runtime.exec
// ❌
Runtime.getRuntime().exec("ls " + userDir)

// ✅
ProcessBuilder pb = new ProcessBuilder("ls", userDir)
pb.redirectErrorStream(true)
Process process = pb.start()
```

---

## Permissions et élévation de privilèges

### Principe du moindre privilège
```python
# Ne pas tourner en root si pas nécessaire
# Vérifier et rejeter si root non requis

import os

if os.geteuid() == 0:
    print("Error: do not run this tool as root")
    sys.exit(1)
```

```java
// Vérifier les permissions avant les opérations sensibles
SecurityManager sm = System.getSecurityManager();
if (sm != null) {
    sm.checkRead(filePath);
}
```

### Élévation ponctuelle (si nécessaire)
Préférer `sudo` avec des règles `/etc/sudoers` précises plutôt qu'un binaire setuid. Si un binaire setuid est inévitable, il doit :
- Dropper les privilèges dès que possible
- Valider toutes les entrées avant l'élévation
- Ne jamais appeler `system()` ou `popen()` avec des données utilisateur

---

## Stockage sécurisé des credentials

```python
# ✅ Utiliser le keyring système (cross-platform)
import keyring

# Stocker
keyring.set_password("myapp", "api_key", secret_value)

# Récupérer
api_key = keyring.get_password("myapp", "api_key")
```

```python
# ✅ Config fichier avec permissions restrictives
import os
from pathlib import Path

config_dir = Path.home() / '.config' / 'myapp'
config_dir.mkdir(parents=True, exist_ok=True)

config_file = config_dir / 'credentials'
config_file.write_text(json.dumps(creds))
config_file.chmod(0o600)  # lecture/écriture seulement pour le propriétaire
```

**À éviter :**
- Stocker des tokens dans `~/.bashrc` ou `~/.zshrc` (partagé entre sessions, dans l'historique)
- Passer des secrets comme argument CLI (`--password=secret` → visible dans `ps aux`)
- Hardcoder des credentials dans le binaire

```bash
# ❌ Visible dans ps aux et l'historique bash
myapp --api-key=sk-1234567890

# ✅ Lire depuis l'environnement ou un fichier de config
MYAPP_API_KEY=sk-1234567890 myapp
# ou
myapp --api-key-file ~/.config/myapp/key
```

---

## Fichiers temporaires

```python
# ❌ Fichier temporaire prévisible → TOCTOU
tmpfile = f"/tmp/myapp_{os.getpid()}.tmp"

# ✅ Fichier temporaire sécurisé
import tempfile

with tempfile.NamedTemporaryFile(mode='w', suffix='.tmp', delete=True) as f:
    f.write(sensitive_data)
    # Automatiquement supprimé à la sortie du context manager

# Pour un répertoire temporaire
with tempfile.TemporaryDirectory() as tmpdir:
    # tmpdir est privé (chmod 700) et supprimé automatiquement
    pass
```

```java
// Java
Path tempFile = Files.createTempFile("myapp-", ".tmp");
tempFile.toFile().deleteOnExit();
// Permissions restrictives
Files.setPosixFilePermissions(tempFile,
    PosixFilePermissions.fromString("rw-------"));
```

---

## Mises à jour et intégrité

### Vérifier les mises à jour de façon sécurisée
```python
# Vérifier la signature d'un binaire téléchargé avant installation
import hashlib

def verify_download(filepath: str, expected_sha256: str) -> bool:
    """Vérifier l'intégrité avant d'exécuter un binaire téléchargé"""
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest() == expected_sha256
```

- Télécharger les mises à jour via HTTPS uniquement
- Vérifier la signature GPG si disponible
- Ne jamais exécuter un script téléchargé sans vérification (`curl | bash` → dangereux)

---

## Applications Electron / Desktop Web

```js
// ❌ Electron — désactiver les protections
const win = new BrowserWindow({
  webPreferences: {
    nodeIntegration: true,    // ❌ donne accès à Node.js au renderer
    contextIsolation: false,  // ❌ supprime l'isolation
  }
})

// ✅ Electron sécurisé
const win = new BrowserWindow({
  webPreferences: {
    nodeIntegration: false,        // renderer n'a pas accès à Node.js
    contextIsolation: true,        // isolation entre main et renderer
    sandbox: true,                 // renderer isolé dans un sandbox
    preload: path.join(__dirname, 'preload.js')  // bridge contrôlé
  }
})
```

```js
// preload.js — exposer seulement ce qui est nécessaire
const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('api', {
  // ✅ Interface minimale et contrôlée
  openFile: () => ipcRenderer.invoke('dialog:openFile'),
  saveData: (data) => ipcRenderer.invoke('fs:saveData', data)
  // Jamais : ipcRenderer.send directement, accès filesystem direct, etc.
})
```

**Règles Electron :**
- `nodeIntegration: false` + `contextIsolation: true` — toujours
- Valider toutes les données reçues via IPC dans le main process
- Pas de `eval()` ou `new Function()` dans le renderer
- Mettre à jour Electron régulièrement (hérite des CVE de Chromium)
- `allowRunningInsecureContent: false` (défaut, ne pas changer)

---

## CLI — Bonnes pratiques supplémentaires

### Historique des commandes
```bash
# Les secrets passés en CLI restent dans ~/.bash_history
# Conseiller aux utilisateurs de préfixer avec un espace (bash) ou d'utiliser des variables d'env
export API_KEY="sk-..."  # pas dans l'historique si dans .env
```

### Timeout et signaux
```python
import signal

def timeout_handler(signum, frame):
    raise TimeoutError("Operation timed out")

signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(30)  # timeout 30 secondes

try:
    perform_sensitive_operation()
finally:
    signal.alarm(0)  # annuler le timeout
```

### Verrouillage de fichier
```python
import fcntl

with open('/var/lock/myapp.lock', 'w') as lockfile:
    try:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # instance unique garantie
        run_app()
    except IOError:
        print("Another instance is running")
        sys.exit(1)
```
