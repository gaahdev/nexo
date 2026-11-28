# NEXO — Mensageiro Privado com Criptografia Ponta a Ponta (E2EE)

O **NEXO** é um aplicativo de mensagens focado em **confidencialidade absoluta, minimização de metadados e criptografia ponta a ponta real**. Combina a simplicidade de cadastro por número de telefone e código OTP via SMS com garantias criptográficas baseadas no **Protocolo Signal (`X3DH` + `Double Ratchet` + `XChaCha20-Poly1305 AEAD`)**, armazenamento zero-plaintext em **MongoDB**, mídias de visualização única com bloqueio atômico de concorrência, proteção nativa de tela (`FLAG_SECURE`) e chaves protegidas no **Android Keystore**.

---

## 1. Estrutura do Projeto

```text
nexo/
├── shared/                     # Motor E2EE Signal (X3DH + Double Ratchet + AEAD) e Contratos TypeScript
│   └── src/
│       ├── crypto.ts           # X25519, Ed25519, HKDF-SHA256, HMAC-SHA256, XChaCha20-Poly1305, Safety Numbers
│       ├── types.ts            # Envelopes criptografados, PreKey bundles, estados efêmeros e WebSocket
│       └── crypto.test.ts      # Testes unitários criptográficos e de proteção contra replay/adulteração
├── backend/                    # API REST + WebSocket Real-Time + MongoDB Zero-Plaintext (Node.js + TS)
│   └── src/
│       ├── config/env.ts       # Validação de variáveis de ambiente e segredos HMAC/JWT
│       ├── database/           # 11 Collections MongoDB obrigatórias + security_events + TTL indexes
│       ├── middleware/         # JWT + validação de sessão/dispositivo ativo, Rate Limiting anônimo, Erros
│       ├── modules/
│       │   ├── auth/           # OTP de uso único (HMAC), anti-enumeração, Twilio/Webhook/Sandbox SMS
│       │   ├── users/          # Perfil, busca por NEXO ID (nx_...), QR Code, Contatos, Bloqueios, Settings
│       │   ├── conversations/  # Conversas, Mensagens E2EE, Paginação por cursor, Expiração efêmera
│       │   ├── media/          # Upload criptografado (S3/R2/MinIO/Local) e consumo atômico 1x
│       │   ├── notifications/  # Push privado Firebase Cloud Messaging (wake-up genérico sem conteúdo)
│       │   ├── security/       # Gestão/revogação de dispositivos, verificação de contatos, Denúncias, Admin
│       │   └── websocket/      # Hub WebSocket autenticado + varredura determinística de expiração
│       └── backend.test.ts     # Suíte completa de testes de integração, E2EE, WebSocket e Segurança (IDOR/Replay)
├── mobile/                     # Aplicativo React Native + TypeScript (Android prioritário + preparado para iOS)
│   ├── android/                # Projeto Gradle Android (APK & AAB) + Módulo Nativo Kotlin (FLAG_SECURE + Keystore)
│   ├── ios/                    # Bridge Swift preparada para iOS (Keychain ThisDeviceOnly + captura de tela)
│   └── src/
│       ├── native/             # NexoNativeSecurity (FLAG_SECURE, Android Keystore AES-256-GCM, Cache wipe)
│       ├── crypto/             # Motor E2EE Mobile integrado ao Keystore + derivação de PIN
│       ├── services/           # Cliente HTTP/WebSocket com refresh automático de sessão e reconexão
│       ├── navigation/         # Registro completo das 29 telas obrigatórias
│       ├── App.tsx             # Interface Dark Obsidian com todas as 29 telas e cortina de multitarefa
│       └── mobile.test.ts      # Suíte de testes automatizados do aplicativo Mobile
├── admin/                      # Painel Administrativo Zero-Knowledge separado (Saúde, Denúncias, SMS, Sem acesso a chats)
├── infrastructure/             # Docker Compose para MongoDB 7.0 e MinIO (Storage S3 compatível)
├── scripts/                    # Scripts de build e verificação Android (APK & AAB)
├── docs/                       # Documentação detalhada de arquitetura, API, criptografia, retenção e deploy
└── .env.example                # Exemplo completo de variáveis de ambiente sem credenciais fixas
```

---

## 2. Início Rápido (Desenvolvimento e Testes)

### Pré-requisitos
- **Node.js** `>= 20.x` (testado em `v24.16.0`) e **npm** `>= 10.x`
- **MongoDB** `>= 6.0` ou `7.0` (ou via Docker: `docker compose -f infrastructure/docker-compose.yml up -d`)
- **OpenJDK 17/21** e **Android SDK** para compilação de binários Android `.apk` / `.aab`

### 1. Configurar variáveis de ambiente
Copie o arquivo [`.env.example`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/.env.example) para `.env` na raiz e ajuste os segredos:
```powershell
Copy-Item .env.example .env
```

### 2. Instalar dependências e compilar todos os módulos
```powershell
npm install
Push-Location mobile; npm install; Pop-Location
npm run build
```

### 3. Executar todas as suítes de testes (Criptografia E2EE + Backend + Segurança + Mobile)
```powershell
npm test
```

### 4. Iniciar os serviços
- **Backend API & WebSocket (`http://localhost:4000` / `ws://localhost:4000/ws`)**:
  ```powershell
  npm run dev:backend
  ```
- **Painel Administrativo Zero-Knowledge (`http://localhost:4100`)**:
  ```powershell
  npm run dev:admin
  ```
- **Aplicativo Mobile React Native**:
  ```powershell
  npm run dev:mobile
  ```

---

## 3. Documentação Completa

Consulte os guias detalhados na pasta `docs/`:

1. [Arquitetura e Criptografia Ponta a Ponta (`X3DH` + `Double Ratchet` + `AEAD`)](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/docs/ARCHITECTURE_AND_CRYPTOGRAPHY.md)
2. [Referência da API REST, WebSocket e Collections MongoDB](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/docs/API_AND_WEBSOCKET.md)
3. [Compilação Android (APK/AAB), iOS, Configuração de SMS/Firebase/S3 e Deploy](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/docs/BUILD_DEPLOY_AND_OPERATIONS.md)
4. [Política de Retenção, Minimização de Metadados e Limitações de Privacidade](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/docs/PRIVACY_RETENTION_AND_LIMITATIONS.md)



node scripts/start-web-client.js
