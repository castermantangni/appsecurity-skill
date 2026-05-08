# Sécurité Mobile — iOS & Android

## Stockage sécurisé des données

### iOS
```swift
// ✅ Keychain pour les secrets (tokens, clés, mots de passe)
import Security

func saveToKeychain(key: String, value: String) -> Bool {
    let data = value.data(using: .utf8)!
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: key,
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ]
    SecItemDelete(query as CFDictionary)  // supprimer si existant
    return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
}

// ❌ Ne jamais stocker des secrets dans UserDefaults
UserDefaults.standard.set(token, forKey: "access_token")  // ❌ pas chiffré
```

### Android
```kotlin
// ✅ EncryptedSharedPreferences (Jetpack Security)
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

val masterKey = MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
    .build()

val prefs = EncryptedSharedPreferences.create(
    context,
    "secure_prefs",
    masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
)

prefs.edit().putString("access_token", token).apply()

// ❌ SharedPreferences classique — lisible sans root sur certains appareils
getSharedPreferences("prefs", MODE_PRIVATE).edit()
    .putString("access_token", token).apply()  // ❌
```

---

## Communication réseau

### Certificate Pinning
```swift
// iOS — URLSession avec pinning
class PinningDelegate: NSObject, URLSessionDelegate {
    let pinnedCertificates: [Data]

    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

        guard let serverTrust = challenge.protectionSpace.serverTrust,
              let certificate = SecTrustGetCertificateAtIndex(serverTrust, 0),
              let serverCertData = SecCertificateCopyData(certificate) as Data? else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        if pinnedCertificates.contains(serverCertData) {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}
```

```kotlin
// Android — OkHttp avec pinning
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient

val certificatePinner = CertificatePinner.Builder()
    .add("api.myapp.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    .build()

val client = OkHttpClient.Builder()
    .certificatePinner(certificatePinner)
    .build()
```

**Attention :** Le certificate pinning doit prévoir une procédure de mise à jour (rotation du certificat sans casser l'app).

### Règles réseau
- Toutes les communications → HTTPS uniquement (pas d'exception en dev si possible)
- iOS : `App Transport Security` actif (pas de `NSAllowsArbitraryLoads: true`)
- Android : `network_security_config.xml` — désactiver cleartext en production

```xml
<!-- Android res/xml/network_security_config.xml -->
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system"/>
        </trust-anchors>
    </base-config>
</network-security-config>
```

---

## Authentification mobile

```swift
// iOS — Biométrie avec Secure Enclave
import LocalAuthentication

func authenticateWithBiometrics(completion: @escaping (Bool) -> Void) {
    let context = LAContext()
    var error: NSError?

    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
        completion(false)
        return
    }

    context.evaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics,
        localizedReason: "Confirmer votre identité"
    ) { success, _ in
        DispatchQueue.main.async { completion(success) }
    }
}
```

```kotlin
// Android — BiometricPrompt
import androidx.biometric.BiometricPrompt

val biometricPrompt = BiometricPrompt(this, executor,
    object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            // Accès accordé — utiliser result.cryptoObject si nécessaire
        }
        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            // Gérer l'erreur
        }
    })

val promptInfo = BiometricPrompt.PromptInfo.Builder()
    .setTitle("Authentification")
    .setSubtitle("Utiliser votre empreinte")
    .setNegativeButtonText("Annuler")
    .build()

biometricPrompt.authenticate(promptInfo)
```

---

## Données sensibles — Protection

### Ne pas exposer dans les logs
```kotlin
// Android
// ❌
Log.d("Auth", "Token: $accessToken")

// ✅ — Désactiver les logs sensibles en production
if (BuildConfig.DEBUG) {
    Log.d("Auth", "Login successful")
}
```

### Screenshots et multitâche
```kotlin
// Android — empêcher les screenshots sur les écrans sensibles
window.setFlags(
    WindowManager.LayoutParams.FLAG_SECURE,
    WindowManager.LayoutParams.FLAG_SECURE
)
```

```swift
// iOS — cacher le contenu lors du passage en arrière-plan
func applicationDidEnterBackground(_ application: UIApplication) {
    let blurView = UIVisualEffectView(effect: UIBlurEffect(style: .light))
    blurView.frame = window?.bounds ?? .zero
    blurView.tag = 999
    window?.addSubview(blurView)
}

func applicationWillEnterForeground(_ application: UIApplication) {
    window?.viewWithTag(999)?.removeFromSuperview()
}
```

### Clipboard
Éviter de copier des données sensibles dans le presse-papier (tokens, mots de passe). Si nécessaire, vider après un délai court.

---

## OWASP Mobile Top 10 — Résumé

| # | Catégorie | Vérifications clés |
|---|---|---|
| M1 | Improper Credential Usage | Pas de credentials hardcodés, pas de secrets dans le code |
| M2 | Inadequate Supply Chain Security | Vérifier les dépendances tierces |
| M3 | Insecure Authentication | Biométrie + PIN fallback, pas de contournement possible |
| M4 | Insufficient Input/Output Validation | Valider côté serveur aussi |
| M5 | Insecure Communication | HTTPS + certificate pinning |
| M6 | Inadequate Privacy Controls | Minimiser la collecte, chiffrer les données locales |
| M7 | Insufficient Binary Protections | Obfuscation (ProGuard/R8), anti-debugging |
| M8 | Security Misconfiguration | Mode debug off en prod, permissions minimales |
| M9 | Insecure Data Storage | Keychain/EncryptedSharedPreferences, pas de cleartext |
| M10 | Insufficient Cryptography | Algorithmes à jour, pas de crypto custom |

---

## Permissions — Principe du moindre privilège

```kotlin
// Android — ne demander que les permissions nécessaires au moment où elles sont nécessaires
// ❌ Déclarer toutes les permissions au démarrage
// ✅ Demander contextuellement

ActivityCompat.requestPermissions(
    this,
    arrayOf(Manifest.permission.CAMERA),
    CAMERA_REQUEST_CODE
)
```

```swift
// iOS — expliquer pourquoi avant de demander (obligatoire depuis iOS 14)
// Info.plist
// NSCameraUsageDescription: "Pour scanner vos documents"
// NSLocationWhenInUseUsageDescription: "Pour trouver les agences proches"

AVCaptureDevice.requestAccess(for: .video) { granted in
    // ...
}
```
