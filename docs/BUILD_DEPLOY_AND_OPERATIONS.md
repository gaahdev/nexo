# Guia de Compilação (Android APK/AAB & iOS), Integrações e Deploy

## 1. Compilação do Aplicativo Android (APK e AAB)

O projeto Android nativo em [`mobile/android/`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/mobile/android) está configurado com:
- `compileSdkVersion = 35`, `targetSdkVersion = 35`, `minSdkVersion = 26`
- Módulo nativo Kotlin [`NexoSecurityModule.kt`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/mobile/android/app/src/main/java/com/nexo/messenger/security/NexoSecurityModule.kt) registrado em `MainApplication.kt`
- `WindowManager.LayoutParams.FLAG_SECURE` ativo desde o `onCreate` da `MainActivity.kt`
- `android:allowBackup="false"` e `data_extraction_rules.xml` bloqueando extração de chaves para backups em nuvem
- ProGuard / R8 habilitado para builds de release

### Comandos de Verificação e Build via Script PowerShell
Use o script [`scripts/build-android.ps1`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/scripts/build-android.ps1):

```powershell
# 1. Validar tipagem TypeScript e rodar testes criptográficos Mobile
.\scripts\build-android.ps1 -Target verify

# 2. Gerar APK de Debug para Emulador ou Aparelho USB
.\scripts\build-android.ps1 -Target debug-apk

# 3. Gerar APK de Release Assinado
.\scripts\build-android.ps1 -Target release-apk

# 4. Gerar Android App Bundle (AAB) para publicação na Google Play Store
.\scripts\build-android.ps1 -Target release-aab
```

### Configurando Assinatura de Release (Keystore de Produção)
Para assinar o APK/AAB de produção com sua própria chave, defina as propriedades no `~/.gradle/gradle.properties` ou via variáveis de ambiente (nunca comite o `.jks` no repositório):
```properties
NEXO_UPLOAD_STORE_FILE=/caminho/seguro/nexo-release.jks
NEXO_UPLOAD_STORE_PASSWORD=sua_senha_forte
NEXO_UPLOAD_KEY_ALIAS=nexo_release_key
NEXO_UPLOAD_KEY_PASSWORD=sua_senha_da_chave
```

---

## 2. Preparação e Compilação iOS

O projeto mantém arquitetura compatível com iOS e inclui a bridge nativa Swift em [`mobile/ios/NexoSecurityBridge.swift`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/mobile/ios/NexoSecurityBridge.swift).
Para compilar em um ambiente macOS com Xcode:
1. Instale os pods: `cd mobile/ios && pod install`
2. Execute: `npm --prefix mobile run ios`

---

## 3. Configuração de Provedores Externos (`.env`)

Todas as integrações externas são configuradas exclusivamente por variáveis de ambiente no arquivo `.env` (baseado no [`.env.example`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/.env.example)):

### A. Provedor de SMS (Twilio ou Webhook Customizado)
- Em desenvolvimento (`SMS_PROVIDER=console`), o backend processa o fluxo real de OTP com hash HMAC-SHA256 sem expor o código em logs.
- Para ativar **Twilio** em produção:
  ```env
  SMS_PROVIDER=twilio
  TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
  TWILIO_AUTH_TOKEN=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
  TWILIO_FROM_NUMBER=+15551234567
  ```
- Para ativar um **Gateway SMS via Webhook**:
  ```env
  SMS_PROVIDER=webhook
  SMS_WEBHOOK_URL=https://seu-gateway-sms.interno/send
  SMS_WEBHOOK_BEARER_TOKEN=seu_token_privado
  ```

### B. Armazenamento de Mídia Criptografada (Cloudflare R2 / AWS S3 / MinIO)
- Por padrão em desenvolvimento, utiliza `STORAGE_PROVIDER=local_encrypted` (que grava apenas blobs já criptografados no cliente com permissão `0600` e faz wipe com bytes aleatórios antes de excluir).
- Para usar **Cloudflare R2, MinIO ou AWS S3** em produção:
  ```env
  STORAGE_PROVIDER=s3
  S3_ENDPOINT=https://<ACCOUNT_ID>.r2.cloudflarestorage.com
  S3_REGION=auto
  S3_BUCKET=nexo-encrypted-blobs
  S3_ACCESS_KEY_ID=sua_access_key
  S3_SECRET_ACCESS_KEY=sua_secret_key
  S3_FORCE_PATH_STYLE=true
  ```

### C. Notificações Push Privadas (Firebase Cloud Messaging)
- O serviço [`pushService.ts`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/backend/src/modules/notifications/pushService.ts) envia **apenas um sinal genérico de wake-up** (`"Você recebeu uma nova mensagem."`), jamais transmitindo texto, remetente ou mídia para o Google/Firebase.
  ```env
  FCM_ENABLED=true
  FCM_PROJECT_ID=nexo-private-messenger
  FCM_CLIENT_EMAIL=firebase-adminsdk@nexo-private-messenger.iam.gserviceaccount.com
  FCM_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
  ```
