# Política de Retenção, Minimização de Metadados e Limitações de Privacidade

## 1. Minimização de Metadados e Política Zero-Plaintext (Seção 17)

O NEXO foi projetado sob o princípio de **Zero-Knowledge Operacional**:

1. **Números de Telefone**:
   - O número de telefone informado no cadastro nunca é salvo em texto claro no MongoDB.
   - O servidor calcula `phoneBlindHash = HMAC-SHA256(PHONE_HMAC_PEPPER, normalizedE164Phone)`.
   - Nenhum endpoint da API retorna números de telefone para outros usuários. O contato entre usuários ocorre via **Identificador Exclusivo NEXO (`nx_...`)** ou **QR Code**.
2. **Conteúdo de Mensagens e Mídias**:
   - O backend rejeita com `HTTP 400 PLAINTEXT_PAYLOAD_REJECTED` qualquer requisição que tente enviar campos de texto legível (`text`, `body`, `plaintext`, `mediaKey`).
   - Apenas envelopes `NEXO-SIGNAL-DR-V1` (`XChaCha20-Poly1305`) e blobs binários previamente criptografados no cliente são aceitos.
3. **Sanitização Estrita de Logs**:
   - O logger central ([`backend/src/utils/logger.ts`](file:///c:/Users/Micro/Documents/WindowsPowerShell/nexo/backend/src/utils/logger.ts)) filtra recursivamente qualquer chave sensível (`otp`, `code`, `phone`, `token`, `privateKey`, `ciphertext`, `payload`, `mediaKey`, `nonce`) e mascara padrões de telefone E.164 ou JWTs.
4. **Endereços IP**:
   - Endereços IP não são armazenados nas collections `users`, `messages`, `conversations` ou `sessions`.
   - Para proteção contra força bruta e rate limiting em memória, o IP é transformado em um hash anônimo com sal diário rotativo (`hashIpForRateLimit`).

---

## 2. Política de Retenção e Expiração Efêmera (Seção 9 e 17)

| Tipo de Dado | Retenção no Servidor | Mecanismo de Exclusão |
| :--- | :--- | :--- |
| **Códigos OTP (`otp_requests`)** | 5 minutos (ou uso único imediato) | Invalidação imediata no uso + MongoDB TTL Index (`expiresAt`). |
| **Mídias de Visualização Única (`media`)** | Até o consumo único (ou máx. 24h se não aberta) | Sobrescrita com bytes aleatórios e exclusão imediata no `POST /api/media/consume` + varredura a cada 10s + TTL Index. |
| **Mensagens Temporárias (`messages`)** | 30s, 1m, 5m, 15m, 1h, 6h, 12h, 24h, 7d ou personalizado | Filtro em tempo de consulta + Varredura determinística a cada 10s (`sweepExpiredMessagesAndMedia`) com evento WebSocket `message:expired` + MongoDB TTL Index. |
| **Eventos de Segurança (`security_events`)** | 30 dias | MongoDB TTL Index automático. |
| **Sessões Revogadas (`sessions`)** | Removidas após expiração do TTL | Revogação imediata em banco + desconexão WebSocket + TTL Index. |

---

## 3. Limitações Técnicas Documentadas com Transparência (Seções 9, 10 e 13)

Para manter honestidade técnica e segurança real sem promessas falsas:

1. **Câmeras Externas (Ameaça Física / Analog Hole)**:
   - O `FLAG_SECURE` nativo no Android bloqueia capturas de tela do sistema operacional, gravações de tela convencionais, Google Assistant e miniaturas na multitarefa. Entretanto, **nenhum software pode impedir que o destinatário fotografe fisicamente a tela do celular usando outro aparelho ou câmera externa**.
2. **Dispositivos Android Modificados (Root / Custom ROMs com Xposed/Frida)**:
   - Em aparelhos do destinatário que possuam acesso root e módulos de kernel modificados especificamente para ignorar o `FLAG_SECURE` do SurfaceFlinger, o sistema operacional do destinatário pode não respeitar a flag de proteção de janela.
3. **Limitações de Captura de Tela no iOS**:
   - Diferente do Android (`FLAG_SECURE`), o iOS não fornece uma API pública oficial que bloqueie 100% das capturas de tela nativas do sistema. No iOS, o NEXO oculta o conteúdo automaticamente na multitarefa, monitora `UIScreen.capturedDidChangeNotification` (gravação/espelhamento de tela) e `userDidTakeScreenshotNotification` para fechar imediatamente mídias sensíveis.
4. **Dispositivos Offline e Sincronização de Expiração**:
   - O servidor destrói as mensagens e mídias expiradas de forma determinística mesmo que o destinatário esteja offline. Caso um dispositivo já tenha baixado e descriptografado uma mensagem antes de perder totalmente a conexão com a internet, a exclusão local nesse dispositivo é executada pelo timer local do aplicativo; se o relógio do sistema do usuário for manipulado offline, o servidor recusará qualquer interação com a mensagem já expirada assim que o aparelho reconectar.
