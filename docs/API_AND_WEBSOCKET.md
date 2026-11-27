# Referência da API REST, WebSocket e Banco de Dados MongoDB

## 1. Collections MongoDB e Índices (Seção 16)

Todas as collections estão definidas em [`backend/src/database/models.ts`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/backend/src/database/models.ts):

1. **`users`**: `nexoId` (unique), `phoneBlindHash` (unique HMAC-SHA256, nunca armazena telefone em texto), `displayName`, `accountStatus`, `privacySettings`, `appSettings`.
2. **`identities`**: `{ userId, deviceId }` (unique), `identitySigningPublicKey`, `identityDhPublicKey`, `identityFingerprint`, `signedPreKey`, `oneTimePreKeys`, `keyVersion`.
3. **`devices`**: `{ userId, deviceId }` (unique), `deviceLabel`, `platform`, `publicIdentityFingerprint`, `state` (`active` | `revoked`), `lastActiveAt`.
4. **`conversations`**: `participantIds` (index), `participantPairKey` (unique), `ephemeralTtlSeconds`, `expirationTrigger`, `conversationExpiresAt` (**TTL index**).
5. **`messages`**: `{ conversationId, createdAt: -1 }`, `encryptedEnvelope` (somente ciphertext AEAD + cabeçalho ratchet), `contentType`, `viewOnce`, `deliveryStatus`, `expiresAt` (**TTL index**), `clientNonceHash` (unique anti-replay).
6. **`media`**: `storageKey` (unique), `ciphertextSha256`, `consumptionState` (`uploading` | `ready` | `opening` | `consumed` | `expired`), `openingLockToken`, `expiresAt` (**TTL index**).
7. **`contacts`**: `{ ownerUserId, contactUserId }` (unique), `verifiedFingerprint`, `verifiedAt`.
8. **`blocks`**: `{ blockerUserId, blockedUserId }` (unique).
9. **`otp_requests`**: `phoneBlindHash`, `otpHash` (HMAC-SHA256), `attemptsCount`, `maxAttempts`, `cooldownUntil`, `expiresAt` (**TTL index**).
10. **`sessions`**: `userId`, `deviceId`, `refreshTokenHash`, `state`, `expiresAt` (**TTL index**).
11. **`reports`**: `reporterUserId`, `reportedUserId`, `reasonCategory`, `userConsentedEvidenceSummary`, `state`.
12. **`security_events`**: `userId`, `deviceId`, `eventType`, `severity`, `expiresAt` (**TTL index de 30 dias**).

---

## 2. Endpoints da API REST (Seção 20)

Todos os endpoints protegidos exigem o header `Authorization: Bearer <accessToken>`, validam se a sessão e o dispositivo não foram revogados e aplicam validação de schema estrita com `Zod`.

### Autenticação (`/api/auth`)
- `POST /api/auth/request-otp` — Solicita envio de código OTP de 6 dígitos via SMS com proteção anti-enumeração, cooldown de 60s e limite por hora.
- `POST /api/auth/verify-otp` — Verifica o código OTP (máximo de 5 tentativas), valida a assinatura `Ed25519` do `PreKeyBundle` do dispositivo e emite `accessToken` + `refreshToken`.
- `POST /api/auth/refresh` — Rotaciona o `refreshToken` e emite novo `accessToken`.
- `POST /api/auth/logout` — Revoga a sessão atual e encerra o WebSocket do dispositivo.
- `POST /api/auth/revoke-session` — Revoga remotamente uma sessão específica.

### Perfil e Configurações (`/api/profile`, `/api/settings`)
- `GET /api/profile` — Retorna dados do perfil, `nexoId` e fingerprint criptográfico.
- `PUT /api/profile` — Atualiza nome de exibição, status e referência de avatar criptografado.
- `DELETE /api/profile` — Executa destruição completa da conta, chaves públicas, sessões, contatos e mensagens.
- `GET /api/settings` & `PUT /api/settings` — Gerencia configurações de privacidade e aplicativo.

### Usuários e Contatos (`/api/users`, `/api/contacts`)
- `GET /api/users/search?q=<nexoId>` — Localiza usuário por identificador exclusivo `nx_...` (sem expor telefone).
- `GET /api/users/qr` — Gera payload autenticado de QR Code da identidade do usuário.
- `GET /api/users/:id` — Retorna perfil público e um `PublicPreKeyBundle` (consumindo atomicamente uma `OneTimePreKey`) para iniciar sessão X3DH.
- `GET /api/contacts`, `POST /api/contacts`, `DELETE /api/contacts/:id` — Lista, adiciona e remove contatos.
- `POST /api/contacts/block` & `POST /api/contacts/unblock` — Bloqueia e desbloqueia usuários.

### Conversas e Mensagens Criptografadas (`/api/conversations`, `/api/messages`)
- `GET /api/conversations` & `POST /api/conversations` — Lista e inicia conversas individuais (validando bloqueios).
- `GET /api/conversations/:id` & `PUT /api/conversations/:id/settings` — Consulta e altera timer de mensagens temporárias (`ephemeralTtlSeconds`, `expirationTrigger`).
- `DELETE /api/conversations/:id` — Destrói conversa e todos os blobs de mídia associados.
- `GET /api/conversations/:id/messages?limit=25&before=<ISO>` — Paginação por cursor de mensagens criptografadas (protegido contra IDOR).
- `POST /api/messages` — Envia envelope E2EE (`NEXO-SIGNAL-DR-V1`). Rejeita qualquer campo em texto aberto (`PLAINTEXT_PAYLOAD_REJECTED`) e bloqueia nonces repetidos (`409`).
- `POST /api/messages/acknowledge` & `POST /api/messages/read` — Atualiza estado de entrega/leitura e dispara o cronômetro de expiração (`after_read`).
- `DELETE /api/messages/:id?mode=local|everyone` — Exclusão local ou bilateral para ambos os participantes.

### Mídia Criptografada de Visualização Única (`/api/media`)
- `POST /api/media/upload-session` — Inicia sessão autenticada validando tamanho máximo e formato.
- `POST /api/media/complete-upload` — Recebe o blob criptografado e verifica a integridade `SHA-256`.
- `POST /api/media/access` — Concede lock atômico de abertura (`ready -> opening`) com `openingLockToken`. Bloqueia acessos concorrentes ou repetidos (`410 Gone`).
- `POST /api/media/consume` — Marca como consumida, sobrescreve e apaga o blob do storage imediatamente e notifica o remetente via WebSocket.
- `DELETE /api/media/:id` — Remove mídia criptografada.

### Segurança, Denúncias e Painel Admin (`/api/security`, `/api/reports`, `/api/admin`)
- `GET /api/security/devices` & `POST /api/security/revoke-device` — Lista dispositivos/sessões e revoga dispositivos instantaneamente.
- `GET /api/security/identity` & `POST /api/security/rotate-prekey` — Inspeciona identidade e rotaciona `SignedPreKey` + `OneTimePreKeys`.
- `POST /api/security/verify-contact` — Verifica e registra o Safety Number de 60 dígitos / fingerprint de um contato.
- `POST /api/reports` — Registra denúncia com consentimento explícito do usuário.
- `POST /api/admin/login`, `GET /api/admin/dashboard`, `GET /api/admin/reports`, `PUT /api/admin/reports/:id`, `PUT /api/admin/settings/sms-provider` — Operações administrativas zero-knowledge.

---

## 3. Protocolo WebSocket Real-Time (`/ws`)

Conexão via `ws://host/ws?token=<JWT>` ou header `Authorization: Bearer <JWT>`.

### Eventos enviados pelo Servidor (`WebSocketFrame`):
- `auth:ok` — Confirmação de conexão autenticada e início do flush de mensagens pendentes.
- `message:new` — Entrega em tempo real de novo envelope criptografado `NEXO-SIGNAL-DR-V1`.
- `message:delivered` — Confirmação de entrega ao dispositivo destinatário.
- `message:read` — Confirmação de leitura (somente quando permitida pelas configurações de privacidade) e início do timer efêmero.
- `message:expired` — Ordem imediata para remover mensagem expirada da memória local.
- `message:deleted` — Ordem imediata de exclusão bilateral (`mode=everyone`).
- `media:consumed` — Notificação de que uma foto, vídeo ou áudio de visualização única foi consumido e destruído.
- `session:revoked` — Encerramento imediato de sessão quando o dispositivo é revogado.
