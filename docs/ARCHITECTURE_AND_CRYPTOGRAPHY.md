# Arquitetura e Criptografia Ponta a Ponta (E2EE) do NEXO

## 1. Princípios Criptográficos Fundamentais

O NEXO **não inventa protocolos criptográficos**. Toda a camada de confidencialidade implementa a arquitetura do **Protocolo Signal** sobre primitivas auditadas e padronizadas (`@noble/curves`, `@noble/ciphers`, `@noble/hashes`):

| Componente | Algoritmo / Padrão | Finalidade |
| :--- | :--- | :--- |
| **Chave de Assinatura de Identidade** | `Ed25519` (RFC 8032) | Assinar `SignedPreKey` do dispositivo e autenticar a identidade criptográfica do usuário. |
| **Acordo Inicial de Chaves (X3DH)** | `X25519` (RFC 7748) + `HKDF-SHA256` (RFC 5869) | Estabelecer segredo compartilhado assíncrono entre remetente e destinatário mesmo quando o destinatário está offline. |
| **Ratchet Assimétrico e Simétrico** | `Signal Double Ratchet` (`X25519` + `HKDF-SHA256` + `HMAC-SHA256`) | Garantir **Forward Secrecy** (sigilo direto) e **Post-Compromise Security** a cada mensagem trocada. |
| **Cifragem Autenticada de Mensagens e Mídias** | `XChaCha20-Poly1305 AEAD` (chave de 256 bits, nonce de 192 bits, tag MAC de 128 bits) | Criptografar payloads de mensagens e blobs binários de fotos, vídeos e áudios de visualização única. |
| **Verificação de Identidade (Safety Number)** | `SHA-512` iterado (1.024 rodadas por parte) | Gerar código numérico determinístico de **60 dígitos** (12 blocos de 5 dígitos) e payload de **QR Code** anti-MITM. |
| **Proteção Local de Chaves no Dispositivo** | **Android Keystore** (`AES-256-GCM` hardware-backed) / **iOS Keychain** (`ThisDeviceOnly`) | Impedir extração de chaves privadas do sistema de arquivos e bloquear envio para backups em nuvem. |

---

## 2. Fluxo Completo do Acordo de Chaves X3DH

1. **Registro do Dispositivo**:
   - No dispositivo, o NEXO gera:
     - Par de chaves de identidade de assinatura `IK_Sign` (`Ed25519`) e acordo `IK_DH` (`X25519`).
     - Par de chaves pré-assinadas `SPK` (`X25519`) assinado por `IK_Sign`.
     - Lote de chaves descartáveis de uso único `OPK_1 ... OPK_n` (`X25519`).
   - **Somente as chaves públicas** são enviadas ao servidor MongoDB (`collection: identities`). As chaves privadas jamais saem do dispositivo.
2. **Início de Conversa (Alice -> Bob)**:
   - Alice solicita o `PublicPreKeyBundle` de Bob (`GET /api/users/:id`). O servidor entrega `IK_B`, `SPK_B` (com assinatura) e consome atomicamente uma `OPK_B` da fila.
   - O dispositivo de Alice verifica a assinatura `Ed25519` sobre `SPK_B`. Se falhar, aborta imediatamente (`E2EE_UNTRUSTED_PREKEY_BUNDLE`).
   - Alice gera uma chave efêmera `EK_A` e calcula até 4 operações Diffie-Hellman:
     - `DH1 = X25519(IK_A_priv, SPK_B_pub)`
     - `DH2 = X25519(EK_A_priv, IK_B_pub)`
     - `DH3 = X25519(EK_A_priv, SPK_B_pub)`
     - `DH4 = X25519(EK_A_priv, OPK_B_pub)` (quando `OPK_B` está disponível)
   - O segredo mestre `SK` de 32 bytes é derivado via `HKDF-SHA256(DH1 || DH2 || DH3 [|| DH4], salt=0x00..00, info="NEXO_X3DH_V1_SHARED_SECRET")`.

---

## 3. Double Ratchet e Proteção Contra Replay

- A partir do `SK` do X3DH, a cadeia raiz (`RootKey`) e as cadeias de envio/recebimento (`ChainKey`) avançam a cada mensagem:
  - `MessageKey = HMAC-SHA256(ChainKey, 0x01)`
  - `NextChainKey = HMAC-SHA256(ChainKey, 0x02)`
- O cabeçalho do ratchet (`dhPublicKey`, `previousChainLength`, `messageNumber`) é autenticado como **Associated Data (AAD)** no `XChaCha20-Poly1305`. Qualquer tentativa de adulterar o número da mensagem ou a chave pública invalida a tag Poly1305.
- **Anti-Replay em Duas Camadas**:
  1. **No Servidor**: O backend calcula `clientNonceHash = SHA256(senderId + conversationId + nonce)` com índice `unique` no MongoDB e rejeita pacotes repetidos com `HTTP 409`.
  2. **No Cliente**: O motor Double Ratchet consome e descarta imediatamente cada `MessageKey` e mantém uma janela deslizante de nonces já processados (`E2EE_REPLAY_DETECTED`).

---

## 4. Criptografia de Fotos, Vídeos e Áudios de Visualização Única

1. Quando o usuário seleciona uma foto, grava um vídeo ou grava um áudio privado:
   - O arquivo bruto é lido em memória e criptografado localmente com uma chave simétrica efêmera exclusiva de 256 bits (`mediaKey`) e nonce de 192 bits (`mediaNonce`) usando `XChaCha20-Poly1305`.
   - O cliente calcula `ciphertextSha256 = SHA-256(encryptedBlob)`.
2. **Upload Cego**:
   - O cliente envia apenas o `encryptedBlob` para o Storage (`POST /api/media/upload-session` -> `POST /api/media/complete-upload`).
   - O servidor verifica se o tamanho e o hash `SHA-256` do ciphertext conferem, sem jamais ter acesso à `mediaKey`.
3. **Transporte da Chave via E2EE**:
   - A `mediaKey`, o `mediaNonce` e o `ciphertextSha256` são colocados **dentro do payload da mensagem** criptografada pelo Double Ratchet.
4. **Consumo Atômico e Destruição**:
   - Ao abrir a mídia (`POST /api/media/access`), o MongoDB executa uma transição atômica `findOneAndUpdate({ consumptionState: 'ready' }, { $set: { consumptionState: 'opening', openingLockToken } })`.
   - Duas requisições simultâneas nunca conseguem abrir a mesma mídia.
   - Assim que o visualizador protegido (`FLAG_SECURE`) exibe e encerra a mídia (`POST /api/media/consume`), o servidor sobrescreve o arquivo com bytes aleatórios e o remove do storage, enquanto o cliente zera a memória volátil e o cache local.
