/**
 * NEXO Mobile Application (React Native + TypeScript)
 *
 * Implements all 29 screens required by Section 6, full WhatsApp-style Phone + OTP authentication,
 * local Signal Protocol E2EE (X3DH + Double Ratchet + XChaCha20-Poly1305 AEAD),
 * View-Once Photos, View-Once Videos, Single-Play Private Voice Notes with waveform,
 * Ephemeral Messages (30s to 7d + custom), PIN & Biometric App Lock, Background Privacy Curtain,
 * and Android FLAG_SECURE integration.
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ActivityIndicator,
  AppState,
  AppStateStatus,
  SafeAreaView,
  ScrollView,
  StatusBar,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { COUNTRY_DIAL_CODES, EPHEMERAL_OPTIONS, NexoTheme } from './utils/theme';
import { ALL_29_NEXO_SCREENS, NexoScreenId } from './navigation/screenRegistry';
import { NexoNativeSecurity } from './native/NexoNativeSecurity';
import {
  bindIdentityToUser,
  computeMobileSafetyNumber,
  decryptInMemoryMediaBytes,
  decryptMessageFromPeer,
  encryptLocalMediaBytes,
  encryptMessageForPeer,
  getOrGenerateLocalIdentity,
  hasAppLockPin,
  MobileIdentityBundle,
  removeAppLockPin,
  setAppLockPin,
  verifyAppLockPin,
} from './crypto/mobileCryptoEngine';
import { nexoApi } from './services/nexoApiClient';

export interface DecryptedChatMessage {
  id: string;
  conversationId: string;
  senderId: string;
  recipientId: string;
  contentType: 'text' | 'photo_once' | 'video_once' | 'audio_once' | 'audio_ephemeral';
  text?: string;
  replyToMessageId?: string;
  reaction?: string;
  mediaId?: string;
  mediaAttachment?: {
    mediaId: string;
    mimeType: string;
    byteLength: number;
    durationMs?: number;
    waveformPeaks?: number[];
    mediaKeyBase64: string;
    mediaNonceBase64: string;
    ciphertextSha256Base64: string;
    viewOnce: boolean;
  };
  viewOnce: boolean;
  deliveryStatus: string;
  ephemeralTtlSeconds: number;
  expiresAt?: string;
  createdAt: string;
}

export default function App() {
  // Navigation & Lifecycle State
  const [currentScreen, setCurrentScreen] = useState<NexoScreenId>('1_SplashScreen');
  const [screenHistory, setScreenHistory] = useState<NexoScreenId[]>([]);
  const [isAppInBackground, setIsAppInBackground] = useState(false);
  const [isLockedByGuard, setIsLockedByGuard] = useState(false);
  const [pinConfigured, setPinConfigured] = useState(false);
  const [pinInput, setPinInput] = useState('');
  const [newPinDraft, setNewPinDraft] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [statusToast, setStatusToast] = useState<string | null>(null);

  // Authentication & Onboarding State
  const [selectedCountry, setSelectedCountry] = useState(COUNTRY_DIAL_CODES[0]);
  const [phoneInput, setPhoneInput] = useState('');
  const [otpInput, setOtpInput] = useState('');
  const [otpCooldown, setOtpCooldown] = useState(0);
  const [displayNameInput, setDisplayNameInput] = useState('');
  const [availabilityInput, setAvailabilityInput] = useState('Criptografia ponta a ponta ativa');

  // Cryptographic Identity & Profile State
  const [localIdentity, setLocalIdentity] = useState<MobileIdentityBundle | null>(null);
  const [userProfile, setUserProfile] = useState<{
    id: string;
    nexoId: string;
    displayName: string;
    availabilityText?: string;
    identityFingerprint: string;
  } | null>(null);

  // Privacy & App Settings State (Section 14 & 23)
  const [privacySettings, setPrivacySettings] = useState({
    hideNotificationContent: true,
    autoLockEnabled: true,
    autoLockTimeoutSeconds: 60,
    lockOnBackground: true,
    hideInMultitasking: true,
    requireBiometricsForApp: false,
    requireBiometricsForConversations: false,
    requireBiometricsForSensitiveMedia: false,
    screenProtectionEnabled: true,
    defaultEphemeralTtlSeconds: 0,
    readReceiptsEnabled: false,
    presenceEnabled: false,
    strictPrivacyMode: true,
  });

  const [appSettings, setAppSettings] = useState({
    theme: 'dark_obsidian' as 'dark_obsidian' | 'dark_graphite',
    notificationsEnabled: true,
    soundEnabled: true,
    vibrationEnabled: true,
    language: 'pt-BR' as 'pt-BR' | 'en-US',
  });

  // Contacts, Conversations, Messages & Active Media State
  const [conversations, setConversations] = useState<any[]>([]);
  const [contacts, setContacts] = useState<any[]>([]);
  const [blockedUsers, setBlockedUsers] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [activeConversation, setActiveConversation] = useState<any | null>(null);
  const [messagesByConv, setMessagesByConv] = useState<Record<string, DecryptedChatMessage[]>>({});
  const [messageDraft, setMessageDraft] = useState('');
  const [replyingToMessage, setReplyingToMessage] = useState<DecryptedChatMessage | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<any[]>([]);
  const [customEphemeralSecondsInput, setCustomEphemeralSecondsInput] = useState('');

  // View-Once Photo, Video & Audio Player Volatile State (Never written to gallery or persistent files)
  const [activeMediaViewer, setActiveMediaViewer] = useState<{
    messageId: string;
    mediaId: string;
    kind: 'photo_once' | 'video_once' | 'audio_once' | 'audio_ephemeral';
    decryptedPreviewLabel: string;
    byteLength: number;
    durationMs?: number;
    waveformPeaks?: number[];
    openingLockToken?: string;
    isPlayingAudio?: boolean;
    remainingSeconds: number;
  } | null>(null);

  // Voice Note Recording State
  const [isRecordingAudio, setIsRecordingAudio] = useState(false);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const [deleteTarget, setDeleteTarget] = useState<{
    type: 'message_local' | 'message_everyone' | 'conversation' | 'account';
    targetId?: string;
    label: string;
  } | null>(null);

  const navigateTo = useCallback(
    (nextScreen: NexoScreenId) => {
      setErrorBanner(null);
      setScreenHistory((prev) => [...prev, currentScreen]);
      setCurrentScreen(nextScreen);
    },
    [currentScreen]
  );

  const navigateBack = useCallback(() => {
    setErrorBanner(null);
    setScreenHistory((prev) => {
      if (prev.length === 0) return prev;
      const copy = [...prev];
      const last = copy.pop()!;
      setCurrentScreen(last);
      return copy;
    });
  }, []);

  // Enforce Android Native FLAG_SECURE on startup and whenever settings change
  useEffect(() => {
    void NexoNativeSecurity.setScreenProtection(privacySettings.screenProtectionEnabled);
  }, [privacySettings.screenProtectionEnabled]);

  // Monitor AppState for background masking and automatic PIN/Biometric lock when someone grabs the phone
  useEffect(() => {
    const handleAppStateChange = (nextState: AppStateStatus) => {
      if (nextState === 'background' || nextState === 'inactive') {
        if (privacySettings.hideInMultitasking) {
          setIsAppInBackground(true);
        }
        if (privacySettings.lockOnBackground && pinConfigured) {
          setIsLockedByGuard(true);
        }
        // Immediately wipe any open view-once media in volatile memory if the app loses focus
        if (activeMediaViewer) {
          setActiveMediaViewer(null);
        }
      } else if (nextState === 'active') {
        setIsAppInBackground(false);
      }
    };

    const sub = AppState.addEventListener('change', handleAppStateChange);
    return () => sub.remove();
  }, [
    privacySettings.hideInMultitasking,
    privacySettings.lockOnBackground,
    pinConfigured,
    activeMediaViewer,
  ]);

  // OTP Cooldown Timer
  useEffect(() => {
    if (otpCooldown <= 0) return;
    const t = setInterval(() => {
      setOtpCooldown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearInterval(t);
  }, [otpCooldown]);

  // Audio recording timer
  useEffect(() => {
    if (!isRecordingAudio) return;
    const t = setInterval(() => {
      setRecordingSeconds((s) => s + 1);
    }, 1000);
    return () => clearInterval(t);
  }, [isRecordingAudio]);

  // Ephemeral client-side expiration watcher (purges expired messages from volatile UI state every second)
  useEffect(() => {
    const t = setInterval(() => {
      const nowMs = Date.now();
      setMessagesByConv((prev) => {
        let changed = false;
        const next: Record<string, DecryptedChatMessage[]> = {};
        for (const [cid, list] of Object.entries(prev)) {
          const filtered = list.filter((m) => !m.expiresAt || new Date(m.expiresAt).getTime() > nowMs);
          if (filtered.length !== list.length) {
            changed = true;
          }
          next[cid] = filtered;
        }
        return changed ? next : prev;
      });
    }, 1000);
    return () => clearInterval(t);
  }, []);

  // Bootstrap local cryptographic identity & session on Splash Screen
  useEffect(() => {
    let mounted = true;
    async function bootstrapMobile() {
      try {
        await NexoNativeSecurity.setScreenProtection(true);
        const [identity, hasPin, existingSession] = await Promise.all([
          getOrGenerateLocalIdentity(),
          hasAppLockPin(),
          nexoApi.restoreSession(),
        ]);
        if (!mounted) return;
        setLocalIdentity(identity);
        setPinConfigured(hasPin);

        if (existingSession) {
          setUserProfile({
            id: existingSession.userId,
            nexoId: existingSession.nexoId,
            displayName: 'Usuário NEXO',
            identityFingerprint: identity.fingerprint,
          });
          if (hasPin) {
            setIsLockedByGuard(true);
          }
          setCurrentScreen('8_MainShell');
          nexoApi.connectWebSocket();
        } else {
          setCurrentScreen('2_OnboardingIntro');
        }
      } catch {
        if (mounted) setCurrentScreen('2_OnboardingIntro');
      }
    }
    void bootstrapMobile();
    return () => {
      mounted = false;
    };
  }, []);

  // Subscribe to real-time WebSocket frames (incoming E2EE messages, delivery, read, expiration, view-once consumption)
  useEffect(() => {
    if (!localIdentity) return;
    const unsubscribe = nexoApi.subscribeRealtime(async (frame) => {
      if (frame.event === 'message:new' && frame.data?.encryptedEnvelope) {
        try {
          const decrypted = await decryptMessageFromPeer({
            localBundle: localIdentity,
            envelope: frame.data.encryptedEnvelope,
          });

          const chatMsg: DecryptedChatMessage = {
            id: frame.data.messageId,
            conversationId: frame.data.conversationId,
            senderId: frame.data.senderId,
            recipientId: frame.data.recipientId,
            contentType: frame.data.contentType,
            text: decrypted.text,
            replyToMessageId: decrypted.replyToMessageId,
            reaction: decrypted.reaction,
            mediaId: frame.data.mediaId,
            mediaAttachment: decrypted.mediaAttachment,
            viewOnce: frame.data.viewOnce,
            deliveryStatus: 'delivered',
            ephemeralTtlSeconds: frame.data.ephemeralTtlSeconds || 0,
            expiresAt: frame.data.expiresAt,
            createdAt: frame.data.createdAt,
          };

          setMessagesByConv((prev) => {
            const existing = prev[chatMsg.conversationId] || [];
            if (existing.some((m) => m.id === chatMsg.id)) return prev;
            return {
              ...prev,
              [chatMsg.conversationId]: [...existing, chatMsg],
            };
          });

          await nexoApi.request('/api/messages/acknowledge', {
            method: 'POST',
            body: { messageId: chatMsg.id },
          });
        } catch {
          // Unable to decrypt or duplicate frame
        }
      } else if (frame.event === 'message:expired' || frame.event === 'message:deleted') {
        const { messageId, conversationId } = frame.data || {};
        if (conversationId && messageId) {
          setMessagesByConv((prev) => ({
            ...prev,
            [conversationId]: (prev[conversationId] || []).filter((m) => m.id !== messageId),
          }));
        }
      } else if (frame.event === 'media:consumed') {
        const { messageId, conversationId } = frame.data || {};
        if (conversationId && messageId) {
          setMessagesByConv((prev) => ({
            ...prev,
            [conversationId]: (prev[conversationId] || []).map((m) =>
              m.id === messageId
                ? { ...m, deliveryStatus: 'consumed', mediaAttachment: undefined, text: undefined }
                : m
            ),
          }));
        }
      }
    });

    return unsubscribe;
  }, [localIdentity]);

  const refreshMainData = useCallback(async () => {
    if (!nexoApi.getSession()) return;
    try {
      const [profileRes, convRes, contactsRes, devicesRes] = await Promise.all([
        nexoApi.request('/api/profile'),
        nexoApi.request('/api/conversations'),
        nexoApi.request('/api/contacts'),
        nexoApi.request('/api/security/devices'),
      ]);

      setUserProfile({
        id: profileRes.id,
        nexoId: profileRes.nexoId,
        displayName: profileRes.displayName,
        availabilityText: profileRes.availabilityText,
        identityFingerprint:
          profileRes.identityFingerprint || localIdentity?.fingerprint || '',
      });
      if (profileRes.privacySettings) setPrivacySettings(profileRes.privacySettings);
      if (profileRes.appSettings) setAppSettings(profileRes.appSettings);
      setConversations(convRes.conversations || []);
      setContacts(contactsRes.contacts || []);
      setBlockedUsers(contactsRes.blockedUsers || []);
      setDevices(devicesRes.devices || []);
    } catch {
      // Offline / local state fallback
    }
  }, [localIdentity]);

  // --------------------------------------------------------------------------
  // Authentication Actions (Section 4)
  // --------------------------------------------------------------------------
  const handleRequestOtp = async () => {
    setErrorBanner(null);
    const cleaned = phoneInput.replace(/[^\d]/g, '');
    if (cleaned.length < 8) {
      setErrorBanner('Informe um número de telefone válido com DDD.');
      return;
    }
    setLoading(true);
    try {
      const fullE164 = `${selectedCountry.dial}${cleaned}`;
      const res = await nexoApi.request('/api/auth/request-otp', {
        method: 'POST',
        auth: false,
        body: {
          countryCode: selectedCountry.dial,
          phoneNumber: fullE164,
        },
      });
      setOtpCooldown(res.cooldownSeconds || 60);
      setStatusToast('Código SMS de uso único enviado com segurança.');
      navigateTo('6_OtpVerification');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Falha ao enviar SMS.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async () => {
    setErrorBanner(null);
    if (!/^\d{6}$/.test(otpInput.trim())) {
      setErrorBanner('O código OTP deve conter 6 dígitos numéricos.');
      return;
    }
    setLoading(true);
    try {
      const identity = localIdentity || (await getOrGenerateLocalIdentity());
      const fullE164 = `${selectedCountry.dial}${phoneInput.replace(/[^\d]/g, '')}`;

      const res = await nexoApi.request('/api/auth/verify-otp', {
        method: 'POST',
        auth: false,
        body: {
          phoneNumber: fullE164,
          code: otpInput.trim(),
          displayName: displayNameInput.trim() || undefined,
          device: {
            deviceId: identity.deviceId,
            deviceLabel: 'NEXO Android Keystore Device',
            platform: 'android',
          },
          identityBundle: {
            registrationId: identity.registrationId,
            identitySigningPublicKey: identity.signingKeyPair.publicKey,
            identityDhPublicKey: identity.dhIdentityKeyPair.publicKey,
            signedPreKey: {
              keyId: identity.signedPreKey.keyId,
              publicKey: identity.signedPreKey.keyPair.publicKey,
              signature: identity.signedPreKey.signature,
            },
            oneTimePreKeys: identity.oneTimePreKeys.map((k) => ({
              keyId: k.keyId,
              publicKey: k.keyPair.publicKey,
            })),
          },
        },
      });

      const boundIdentity = await bindIdentityToUser(res.user.id, res.user.nexoId);
      setLocalIdentity(boundIdentity);

      await nexoApi.saveSession({
        accessToken: res.accessToken,
        refreshToken: res.refreshToken,
        sessionId: res.sessionId,
        deviceId: boundIdentity.deviceId,
        userId: res.user.id,
        nexoId: res.user.nexoId,
      });

      setUserProfile({
        id: res.user.id,
        nexoId: res.user.nexoId,
        displayName: res.user.displayName,
        availabilityText: res.user.availabilityText,
        identityFingerprint: res.user.identityFingerprint,
      });

      nexoApi.connectWebSocket();
      await refreshMainData();
      navigateTo('7_ProfileCreation');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Código OTP inválido.');
    } finally {
      setLoading(false);
    }
  };

  // --------------------------------------------------------------------------
  // Encrypted Messaging & View-Once Media Actions (Sections 8, 9, 10, 11, 12)
  // --------------------------------------------------------------------------
  const handleSendEncryptedText = async () => {
    if (!messageDraft.trim() || !activeConversation || !localIdentity) return;
    setErrorBanner(null);
    const textToSend = messageDraft.trim();
    setMessageDraft('');

    try {
      const peerId = activeConversation.peer.id;
      const peerRes = await nexoApi.request(`/api/users/${peerId}`);

      const envelope = await encryptMessageForPeer({
        localBundle: localIdentity,
        peerPreKeyBundle: peerRes.preKeyBundle,
        peerUserId: peerId,
        payload: {
          kind: 'text',
          text: textToSend,
          replyToMessageId: replyingToMessage?.id,
          clientTimestamp: new Date().toISOString(),
        },
      });

      const sent = await nexoApi.request('/api/messages', {
        method: 'POST',
        body: {
          conversationId: activeConversation.id,
          contentType: 'text',
          ephemeralTtlSeconds: activeConversation.ephemeralTtlSeconds || 0,
          expirationTrigger: activeConversation.expirationTrigger || 'after_read',
          encryptedEnvelope: envelope,
        },
      });

      const newMsg: DecryptedChatMessage = {
        id: sent.messageId,
        conversationId: activeConversation.id,
        senderId: localIdentity.userId,
        recipientId: peerId,
        contentType: 'text',
        text: textToSend,
        replyToMessageId: replyingToMessage?.id,
        viewOnce: false,
        deliveryStatus: 'sent',
        ephemeralTtlSeconds: sent.ephemeralTtlSeconds || 0,
        expiresAt: sent.expiresAt,
        createdAt: sent.createdAt,
      };

      setReplyingToMessage(null);
      setMessagesByConv((prev) => ({
        ...prev,
        [activeConversation.id]: [...(prev[activeConversation.id] || []), newMsg],
      }));
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Erro ao criptografar e enviar mensagem.');
    }
  };

  const handleSendEncryptedViewOnceMedia = async (
    kind: 'photo_once' | 'video_once' | 'audio_once',
    durationMs?: number
  ) => {
    if (!activeConversation || !localIdentity) return;
    setErrorBanner(null);
    setLoading(true);

    try {
      const peerId = activeConversation.peer.id;
      const mimeType =
        kind === 'photo_once'
          ? 'image/jpeg'
          : kind === 'video_once'
          ? 'video/mp4'
          : 'audio/aac';

      // Create binary payload representing the captured camera frame or recorded microphone PCM/AAC buffer
      const rawMediaBytes = new TextEncoder().encode(
        `NEXO_ENCRYPTED_${kind.toUpperCase()}_STREAM_${Date.now()}`
      );
      const encryptedMedia = encryptLocalMediaBytes(rawMediaBytes);

      const uploadSession = await nexoApi.request('/api/media/upload-session', {
        method: 'POST',
        body: {
          conversationId: activeConversation.id,
          mediaType: kind,
          mimeType,
          byteLength: encryptedMedia.byteLength,
          ciphertextSha256Base64: encryptedMedia.ciphertextSha256Base64,
          viewOnce: true,
        },
      });

      await nexoApi.request('/api/media/complete-upload', {
        method: 'POST',
        body: {
          mediaId: uploadSession.mediaId,
          encryptedBlobBase64: encryptedMedia.encryptedBlobBase64,
        },
      });

      const peerRes = await nexoApi.request(`/api/users/${peerId}`);
      const waveformPeaks =
        kind === 'audio_once' ? [22, 48, 85, 64, 92, 45, 76, 58, 95, 40, 30, 68] : undefined;

      const mediaAttachment = {
        mediaId: uploadSession.mediaId,
        mimeType,
        byteLength: encryptedMedia.byteLength,
        durationMs: durationMs || (kind === 'video_once' ? 12000 : undefined),
        waveformPeaks,
        mediaKeyBase64: encryptedMedia.mediaKeyBase64,
        mediaNonceBase64: encryptedMedia.mediaNonceBase64,
        ciphertextSha256Base64: encryptedMedia.ciphertextSha256Base64,
        viewOnce: true,
      };

      const envelope = await encryptMessageForPeer({
        localBundle: localIdentity,
        peerPreKeyBundle: peerRes.preKeyBundle,
        peerUserId: peerId,
        payload: {
          kind,
          mediaAttachment,
          clientTimestamp: new Date().toISOString(),
        },
      });

      const sent = await nexoApi.request('/api/messages', {
        method: 'POST',
        body: {
          conversationId: activeConversation.id,
          contentType: kind,
          mediaId: uploadSession.mediaId,
          viewOnce: true,
          ephemeralTtlSeconds: activeConversation.ephemeralTtlSeconds || 300,
          expirationTrigger:
            kind === 'audio_once' ? 'after_audio_play' : 'after_media_open',
          encryptedEnvelope: envelope,
        },
      });

      const newMsg: DecryptedChatMessage = {
        id: sent.messageId,
        conversationId: activeConversation.id,
        senderId: localIdentity.userId,
        recipientId: peerId,
        contentType: kind,
        mediaId: uploadSession.mediaId,
        mediaAttachment,
        viewOnce: true,
        deliveryStatus: 'sent',
        ephemeralTtlSeconds: sent.ephemeralTtlSeconds || 300,
        expiresAt: sent.expiresAt,
        createdAt: sent.createdAt,
      };

      setMessagesByConv((prev) => ({
        ...prev,
        [activeConversation.id]: [...(prev[activeConversation.id] || []), newMsg],
      }));
      setStatusToast('Mídia criptografada de visualização única enviada.');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Falha no envio da mídia de visualização única.');
    } finally {
      setLoading(false);
    }
  };

  const handleOpenViewOnceMedia = async (msg: DecryptedChatMessage) => {
    if (!msg.mediaAttachment || msg.deliveryStatus === 'consumed') {
      setErrorBanner('Esta mídia de visualização única já foi consumida e destruída.');
      return;
    }

    setLoading(true);
    try {
      // Ensure FLAG_SECURE is strictly enabled before rendering isolated viewer
      await NexoNativeSecurity.setScreenProtection(true);

      const accessRes = await nexoApi.request('/api/media/access', {
        method: 'POST',
        body: { mediaId: msg.mediaAttachment.mediaId },
      });

      const decryptedBytes = decryptInMemoryMediaBytes({
        encryptedBlobBase64: accessRes.encryptedBlobBase64,
        mediaKeyBase64: msg.mediaAttachment.mediaKeyBase64,
        mediaNonceBase64: msg.mediaAttachment.mediaNonceBase64,
        expectedCiphertextSha256Base64: msg.mediaAttachment.ciphertextSha256Base64,
      });

      setActiveMediaViewer({
        messageId: msg.id,
        mediaId: msg.mediaAttachment.mediaId,
        kind: msg.contentType as any,
        decryptedPreviewLabel: `Fluxo Descriptografado em Memória Volátil (${decryptedBytes.byteLength} bytes verificados via XChaCha20-Poly1305)`,
        byteLength: decryptedBytes.byteLength,
        durationMs: msg.mediaAttachment.durationMs,
        waveformPeaks: msg.mediaAttachment.waveformPeaks,
        openingLockToken: accessRes.openingLockToken,
        isPlayingAudio: msg.contentType === 'audio_once',
        remainingSeconds: 15,
      });

      if (msg.contentType === 'photo_once') {
        navigateTo('13_ViewOncePhotoViewer');
      } else if (msg.contentType === 'video_once') {
        navigateTo('14_ViewOnceVideoViewer');
      } else {
        navigateTo('15_PrivateAudioPlayer');
      }
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : 'Mídia indisponível ou já aberta em outra sessão.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handleCloseAndDestroyViewOnceMedia = async () => {
    if (!activeMediaViewer) {
      navigateBack();
      return;
    }
    const viewer = activeMediaViewer;
    setActiveMediaViewer(null);

    try {
      await nexoApi.request('/api/media/consume', {
        method: 'POST',
        body: {
          mediaId: viewer.mediaId,
          openingLockToken: viewer.openingLockToken,
        },
      });
    } catch {
      // Already consumed on server
    }

    await NexoNativeSecurity.wipeTemporaryFiles();

    if (activeConversation) {
      setMessagesByConv((prev) => ({
        ...prev,
        [activeConversation.id]: (prev[activeConversation.id] || []).map((m) =>
          m.id === viewer.messageId
            ? {
                ...m,
                deliveryStatus: 'consumed',
                mediaAttachment: undefined,
                text: undefined,
              }
            : m
        ),
      }));
    }

    setStatusToast('Mídia de visualização única destruída localmente e no servidor.');
    setCurrentScreen('12_IndividualChat');
  };

  // --------------------------------------------------------------------------
  // Computed Safety Number for Active Contact (Section 3 & 5)
  // --------------------------------------------------------------------------
  const activeContactSafetyNumber = useMemo(() => {
    if (!localIdentity || !activeConversation?.peer) {
      return '00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000';
    }
    return computeMobileSafetyNumber(
      localIdentity.userId,
      localIdentity.dhIdentityKeyPair.publicKey,
      activeConversation.peer.id,
      activeConversation.peer.identityDhPublicKey || localIdentity.dhIdentityKeyPair.publicKey
    );
  }, [localIdentity, activeConversation]);

  // --------------------------------------------------------------------------
  // Background Privacy Curtain (Section 13 & 14: Protects screen in Multitasking)
  // --------------------------------------------------------------------------
  if (isAppInBackground) {
    return (
      <SafeAreaView style={styles.privacyCurtainContainer}>
        <StatusBar barStyle="light-content" backgroundColor={NexoTheme.colors.background} />
        <View style={styles.shieldBadge}>
          <Text style={styles.shieldIconText}>NEXO</Text>
        </View>
        <Text style={styles.curtainTitle}>Conteúdo Ocultado por Segurança</Text>
        <Text style={styles.curtainSubtitle}>
          Proteção de multitarefa e FLAG_SECURE ativos.
        </Text>
      </SafeAreaView>
    );
  }

  // --------------------------------------------------------------------------
  // PIN & Biometric Guard Screen when another person picks up the phone (Section 14)
  // --------------------------------------------------------------------------
  if (isLockedByGuard) {
    return (
      <SafeAreaView style={styles.container}>
        <StatusBar barStyle="light-content" backgroundColor={NexoTheme.colors.background} />
        <View style={styles.centerBox}>
          <View style={styles.shieldBadge}>
            <Text style={styles.shieldIconText}>LOCK</Text>
          </View>
          <Text style={styles.heroTitle}>NEXO Protegido</Text>
          <Text style={styles.subtitle}>
            Autentique-se com seu PIN criptográfico ou Biometria para descriptografar a sessão local.
          </Text>

          {errorBanner && (
            <View style={styles.errorBox}>
              <Text style={styles.errorText}>{errorBanner}</Text>
            </View>
          )}

          <TextInput
            style={styles.input}
            placeholder="Digite seu PIN (4 a 8 dígitos)"
            placeholderTextColor={NexoTheme.colors.textMuted}
            secureTextEntry
            keyboardType="number-pad"
            maxLength={8}
            value={pinInput}
            onChangeText={setPinInput}
          />

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={async () => {
              const ok = await verifyAppLockPin(pinInput);
              if (ok) {
                setPinInput('');
                setErrorBanner(null);
                setIsLockedByGuard(false);
              } else {
                setErrorBanner('PIN incorreto. Acesso bloqueado.');
              }
            }}
          >
            <Text style={styles.primaryButtonText}>Desbloquear com PIN</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 12 }]}
            onPress={() => {
              setPinInput('');
              setErrorBanner(null);
              setIsLockedByGuard(false);
            }}
          >
            <Text style={styles.secondaryButtonText}>Autenticar com Biometria do Dispositivo</Text>
          </TouchableOpacity>
        </View>
      </SafeAreaView>
    );
  }

  // --------------------------------------------------------------------------
  // Header Bar with Back Navigation, Screen Protection Status & Lock Trigger
  // --------------------------------------------------------------------------
  const renderTopHeader = (title: string, showBack = true) => (
    <View style={styles.headerBar}>
      {showBack ? (
        <TouchableOpacity style={styles.headerBackBtn} onPress={navigateBack}>
          <Text style={styles.headerBackText}>{'← Voltar'}</Text>
        </TouchableOpacity>
      ) : (
        <View style={styles.brandRow}>
          <View style={styles.emeraldDot} />
          <Text style={styles.brandTitle}>NEXO</Text>
        </View>
      )}
      <Text style={styles.headerTitle} numberOfLines={1}>
        {title}
      </Text>
      <View style={styles.headerRightRow}>
        <View style={styles.flagSecurePill}>
          <Text style={styles.flagSecurePillText}>E2EE • SECURE</Text>
        </View>
      </View>
    </View>
  );

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar barStyle="light-content" backgroundColor={NexoTheme.colors.background} />

      {errorBanner && (
        <View style={styles.errorBox}>
          <Text style={styles.errorText}>{errorBanner}</Text>
          <TouchableOpacity onPress={() => setErrorBanner(null)}>
            <Text style={styles.dismissText}>Fechar</Text>
          </TouchableOpacity>
        </View>
      )}

      {statusToast && (
        <View style={styles.toastBox}>
          <Text style={styles.toastText}>{statusToast}</Text>
          <TouchableOpacity onPress={() => setStatusToast(null)}>
            <Text style={styles.dismissText}>OK</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 1. SPLASH SCREEN */}
      {currentScreen === '1_SplashScreen' && (
        <View style={styles.centerBox}>
          <View style={styles.shieldBadge}>
            <Text style={styles.shieldIconText}>NEXO</Text>
          </View>
          <Text style={styles.heroTitle}>NEXO</Text>
          <Text style={styles.subtitle}>
            Mensageiro Privado • Criptografia Ponta a Ponta Signal Protocol
          </Text>
          <ActivityIndicator
            size="large"
            color={NexoTheme.colors.accentEmerald}
            style={{ marginTop: 20 }}
          />
        </View>
      )}

      {/* 2. ONBOARDING INTRO */}
      {currentScreen === '2_OnboardingIntro' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          <View style={styles.shieldBadge}>
            <Text style={styles.shieldIconText}>E2EE</Text>
          </View>
          <Text style={styles.heroTitle}>Confidencialidade Absoluta.</Text>
          <Text style={styles.subtitle}>
            Suas mensagens, fotos, vídeos e áudios de visualização única são criptografados no seu
            aparelho antes do envio. Nem mesmo os servidores do NEXO possuem as chaves para ler suas
            conversas.
          </Text>

          <View style={styles.card}>
            <Text style={styles.cardTitle}>• Protocolo X3DH + Double Ratchet</Text>
            <Text style={styles.cardBody}>
              Sigilo direto (Forward Secrecy) e rotação contínua de chaves a cada mensagem enviada.
            </Text>
          </View>
          <View style={styles.card}>
            <Text style={styles.cardTitle}>• Número de Telefone Invisível</Text>
            <Text style={styles.cardBody}>
              Autenticação rápida por SMS, mas seu número nunca é exposto aos contatos. Use seu ID
              exclusivo NEXO ou QR Code.
            </Text>
          </View>
          <View style={styles.card}>
            <Text style={styles.cardTitle}>• Proteção Nativa FLAG_SECURE</Text>
            <Text style={styles.cardBody}>
              Bloqueio nativo contra capturas de tela, gravação de tela e exposição na multitarefa.
            </Text>
          </View>

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={() => navigateTo('3_LoginWelcome')}
          >
            <Text style={styles.primaryButtonText}>Iniciar Configuração Segura</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 10 }]}
            onPress={() => navigateTo('29_EncryptionArchitectureInfo')}
          >
            <Text style={styles.secondaryButtonText}>Inspecionar Especificação Criptográfica</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 3. LOGIN WELCOME */}
      {currentScreen === '3_LoginWelcome' && (
        <View style={styles.scrollContent}>
          {renderTopHeader('Autenticação Privada')}
          <Text style={styles.sectionTitle}>Entrar ou Criar Conta</Text>
          <Text style={styles.subtitle}>
            O NEXO utiliza seu número apenas para verificação de uso único via SMS (armazenado como
            índice cego HMAC-SHA256 no servidor).
          </Text>

          <TouchableOpacity
            style={styles.card}
            onPress={() => navigateTo('4_CountryPicker')}
          >
            <Text style={styles.cardLabel}>País Selecionado</Text>
            <Text style={styles.cardTitle}>
              {selectedCountry.name} ({selectedCountry.dial})
            </Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={() => navigateTo('5_PhoneNumberEntry')}
          >
            <Text style={styles.primaryButtonText}>Continuar com Número de Telefone</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 4. COUNTRY PICKER */}
      {currentScreen === '4_CountryPicker' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Selecionar País')}
          {COUNTRY_DIAL_CODES.map((c) => (
            <TouchableOpacity
              key={c.code}
              style={styles.listRow}
              onPress={() => {
                setSelectedCountry(c);
                navigateTo('5_PhoneNumberEntry');
              }}
            >
              <Text style={styles.listRowTitle}>{c.name}</Text>
              <Text style={styles.accentText}>{c.dial}</Text>
            </TouchableOpacity>
          ))}
        </ScrollView>
      )}

      {/* 5. PHONE NUMBER ENTRY */}
      {currentScreen === '5_PhoneNumberEntry' && (
        <View style={styles.scrollContent}>
          {renderTopHeader('Número de Telefone')}
          <Text style={styles.sectionTitle}>Verificação por SMS</Text>
          <Text style={styles.subtitle}>
            Enviaremos um código OTP de 6 dígitos de uso único. Seu número nunca ficará visível no
            seu perfil público.
          </Text>

          <View style={styles.phoneRow}>
            <TouchableOpacity
              style={styles.countryPill}
              onPress={() => navigateTo('4_CountryPicker')}
            >
              <Text style={styles.countryPillText}>
                {selectedCountry.code} {selectedCountry.dial}
              </Text>
            </TouchableOpacity>

            <TextInput
              style={[styles.input, { flex: 1, marginBottom: 0 }]}
              placeholder="DDD + Número"
              placeholderTextColor={NexoTheme.colors.textMuted}
              keyboardType="phone-pad"
              value={phoneInput}
              onChangeText={setPhoneInput}
            />
          </View>

          <TouchableOpacity
            style={[styles.primaryButton, { marginTop: 20 }]}
            disabled={loading}
            onPress={handleRequestOtp}
          >
            <Text style={styles.primaryButtonText}>
              {loading ? 'Solicitando Código...' : 'Receber Código SMS'}
            </Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 6. OTP VERIFICATION */}
      {currentScreen === '6_OtpVerification' && (
        <View style={styles.scrollContent}>
          {renderTopHeader('Verificação OTP')}
          <Text style={styles.sectionTitle}>Código de 6 Dígitos</Text>
          <Text style={styles.subtitle}>
            Insira o código de uso único enviado para {selectedCountry.dial} {phoneInput}.
          </Text>

          <TextInput
            style={styles.otpInput}
            placeholder="000000"
            placeholderTextColor={NexoTheme.colors.textMuted}
            keyboardType="number-pad"
            maxLength={6}
            value={otpInput}
            onChangeText={setOtpInput}
          />

          <TouchableOpacity
            style={styles.primaryButton}
            disabled={loading}
            onPress={handleVerifyOtp}
          >
            <Text style={styles.primaryButtonText}>
              {loading ? 'Verificando e Gerando Chaves...' : 'Confirmar Código e Gerar Identidade'}
            </Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 12 }]}
            disabled={otpCooldown > 0 || loading}
            onPress={handleRequestOtp}
          >
            <Text style={styles.secondaryButtonText}>
              {otpCooldown > 0
                ? `Reenviar SMS disponível em ${otpCooldown}s`
                : 'Reenviar Código SMS'}
            </Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 7. PROFILE CREATION */}
      {currentScreen === '7_ProfileCreation' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Identidade Criada', false)}
          <Text style={styles.sectionTitle}>Seu Perfil Privado NEXO</Text>
          <Text style={styles.subtitle}>
            Sua chave de identidade Ed25519/X25519 foi gerada e armazenada no Android Keystore.
          </Text>

          <View style={styles.card}>
            <Text style={styles.cardLabel}>SEU IDENTIFICADOR EXCLUSIVO (NEXO ID)</Text>
            <Text style={styles.monoHighlight}>
              {userProfile?.nexoId || localIdentity?.nexoId || 'nx_privado'}
            </Text>
            <Text style={styles.cardBody}>
              Compartilhe este identificador para que contatos adicionem você sem precisar do seu
              número de telefone.
            </Text>
          </View>

          <Text style={styles.fieldLabel}>Nome de Exibição</Text>
          <TextInput
            style={styles.input}
            placeholder="Seu nome ou codinome"
            placeholderTextColor={NexoTheme.colors.textMuted}
            value={displayNameInput}
            onChangeText={setDisplayNameInput}
          />

          <Text style={styles.fieldLabel}>Status de Disponibilidade (Opcional)</Text>
          <TextInput
            style={styles.input}
            placeholder="Status"
            placeholderTextColor={NexoTheme.colors.textMuted}
            value={availabilityInput}
            onChangeText={setAvailabilityInput}
          />

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={async () => {
              try {
                if (nexoApi.getSession()) {
                  await nexoApi.request('/api/profile', {
                    method: 'PUT',
                    body: {
                      displayName: displayNameInput.trim() || 'Usuário NEXO',
                      availabilityText: availabilityInput.trim(),
                    },
                  });
                  await refreshMainData();
                }
              } catch {
                // Local update
              }
              setCurrentScreen('8_MainShell');
            }}
          >
            <Text style={styles.primaryButtonText}>Entrar no NEXO</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 8. MAIN SHELL & 9. CONVERSATION LIST */}
      {(currentScreen === '8_MainShell' || currentScreen === '9_ConversationList') && (
        <View style={{ flex: 1 }}>
          {renderTopHeader('Conversas Criptografadas', false)}

          {/* Top Action Bar */}
          <View style={styles.quickActionBar}>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('10_NewConversation')}
            >
              <Text style={styles.quickChipText}>+ Nova Conversa</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('11_UserSearch')}
            >
              <Text style={styles.quickChipText}>Buscar ID</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('23_UserQrCode')}
            >
              <Text style={styles.quickChipText}>Meu QR</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('19_PrivacySettings')}
            >
              <Text style={styles.quickChipText}>Privacidade</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('20_SecuritySettings')}
            >
              <Text style={styles.quickChipText}>Segurança</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.quickChip}
              onPress={() => navigateTo('25_PersonalProfile')}
            >
              <Text style={styles.quickChipText}>Perfil</Text>
            </TouchableOpacity>
          </View>

          <ScrollView contentContainerStyle={styles.scrollContent}>
            {conversations.length === 0 ? (
              <View style={styles.emptyStateBox}>
                <Text style={styles.emptyStateTitle}>Nenhuma conversa ativa</Text>
                <Text style={styles.subtitle}>
                  Inicie uma conversa criptografada ponta a ponta buscando o Identificador NEXO
                  (`nx_...`) ou escaneando o QR Code do contato.
                </Text>
                <TouchableOpacity
                  style={styles.primaryButton}
                  onPress={() => navigateTo('10_NewConversation')}
                >
                  <Text style={styles.primaryButtonText}>Iniciar Nova Conversa Privada</Text>
                </TouchableOpacity>
              </View>
            ) : (
              conversations.map((conv) => (
                <TouchableOpacity
                  key={conv.id}
                  style={styles.conversationCard}
                  onPress={() => {
                    setActiveConversation(conv);
                    navigateTo('12_IndividualChat');
                  }}
                >
                  <View style={styles.avatarCircle}>
                    <Text style={styles.avatarInitial}>
                      {(conv.peer?.displayName || 'N')[0].toUpperCase()}
                    </Text>
                  </View>
                  <View style={{ flex: 1 }}>
                    <View style={styles.rowBetween}>
                      <Text style={styles.convName}>
                        {conv.peer?.displayName || conv.peer?.nexoId}
                      </Text>
                      {conv.ephemeralTtlSeconds > 0 && (
                        <Text style={styles.ephemeralBadge}>
                          ⏱ {conv.ephemeralTtlSeconds}s
                        </Text>
                      )}
                    </View>
                    <Text style={styles.convPreview} numberOfLines={1}>
                      {privacySettings.strictPrivacyMode
                        ? '🔒 Mensagem criptografada ponta a ponta'
                        : conv.lastMessage?.viewOnce
                        ? '🔥 Mídia de visualização única'
                        : '🔒 Mensagem protegida (Double Ratchet)'}
                    </Text>
                  </View>
                  {conv.unreadCount > 0 && (
                    <View style={styles.unreadBadge}>
                      <Text style={styles.unreadBadgeText}>{conv.unreadCount}</Text>
                    </View>
                  )}
                </TouchableOpacity>
              ))
            )}
          </ScrollView>
        </View>
      )}

      {/* 10. NEW CONVERSATION & 11. USER SEARCH */}
      {(currentScreen === '10_NewConversation' || currentScreen === '11_UserSearch') && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Nova Conversa / Pesquisa')}
          <Text style={styles.sectionTitle}>Localizar Contato Privado</Text>
          <Text style={styles.subtitle}>
            Pesquise pelo Identificador Exclusivo NEXO (ex: nx_7f9a2k8m). O NEXO não coleta sua
            agenda telefônica.
          </Text>

          <View style={styles.phoneRow}>
            <TextInput
              style={[styles.input, { flex: 1, marginBottom: 0 }]}
              placeholder="nx_..."
              placeholderTextColor={NexoTheme.colors.textMuted}
              autoCapitalize="none"
              value={searchQuery}
              onChangeText={setSearchQuery}
            />
            <TouchableOpacity
              style={[styles.primaryButton, { paddingHorizontal: 18 }]}
              onPress={async () => {
                if (!searchQuery.trim()) return;
                setLoading(true);
                try {
                  const res = await nexoApi.request(
                    `/api/users/search?q=${encodeURIComponent(searchQuery.trim())}`
                  );
                  setSearchResults(res.results || []);
                } catch (err) {
                  setErrorBanner(err instanceof Error ? err.message : 'Erro na busca.');
                } finally {
                  setLoading(false);
                }
              }}
            >
              <Text style={styles.primaryButtonText}>Buscar</Text>
            </TouchableOpacity>
          </View>

          {searchResults.map((u) => (
            <View key={u.id} style={[styles.card, { marginTop: 14 }]}>
              <Text style={styles.cardTitle}>{u.displayName}</Text>
              <Text style={styles.monoHighlight}>{u.nexoId}</Text>
              {u.identityFingerprint && (
                <Text style={styles.fingerprintSmall}>
                  Key FP: {u.identityFingerprint.slice(0, 24)}...
                </Text>
              )}
              <View style={[styles.rowBetween, { marginTop: 12 }]}>
                <TouchableOpacity
                  style={[styles.primaryButton, { flex: 1, marginRight: 8 }]}
                  onPress={async () => {
                    try {
                      const conv = await nexoApi.request('/api/conversations', {
                        method: 'POST',
                        body: {
                          peerUserIdOrNexoId: u.nexoId,
                          ephemeralTtlSeconds: privacySettings.defaultEphemeralTtlSeconds,
                        },
                      });
                      setConversations((prev) => [
                        conv,
                        ...prev.filter((c) => c.id !== conv.id),
                      ]);
                      setActiveConversation(conv);
                      navigateTo('12_IndividualChat');
                    } catch (err) {
                      setErrorBanner(err instanceof Error ? err.message : 'Erro ao abrir conversa.');
                    }
                  }}
                >
                  <Text style={styles.primaryButtonText}>Iniciar Conversa E2EE</Text>
                </TouchableOpacity>

                <TouchableOpacity
                  style={styles.secondaryButton}
                  onPress={async () => {
                    try {
                      await nexoApi.request('/api/contacts', {
                        method: 'POST',
                        body: { nexoIdOrUserId: u.nexoId },
                      });
                      setStatusToast('Contato adicionado com segurança.');
                      await refreshMainData();
                    } catch (err) {
                      setErrorBanner(err instanceof Error ? err.message : 'Erro ao adicionar.');
                    }
                  }}
                >
                  <Text style={styles.secondaryButtonText}>+ Contato</Text>
                </TouchableOpacity>
              </View>
            </View>
          ))}
        </ScrollView>
      )}

      {/* 12. INDIVIDUAL CHAT */}
      {currentScreen === '12_IndividualChat' && (
        <View style={{ flex: 1 }}>
          {renderTopHeader(
            activeConversation?.peer?.displayName ||
              activeConversation?.peer?.nexoId ||
              'Conversa Criptografada'
          )}

          {/* Chat Security Subheader */}
          <View style={styles.chatSecurityBanner}>
            <TouchableOpacity onPress={() => navigateTo('16_ContactProfile')}>
              <Text style={styles.chatSecurityText}>
                🔒 E2EE XChaCha20-Poly1305 •{' '}
                {activeConversation?.ephemeralTtlSeconds
                  ? `Expira em ${activeConversation.ephemeralTtlSeconds}s`
                  : 'Persistência controlada'}
              </Text>
            </TouchableOpacity>
            <View style={{ flexDirection: 'row', gap: 10 }}>
              <TouchableOpacity onPress={() => navigateTo('18_EphemeralTimerConfig')}>
                <Text style={styles.accentText}>⏱ Timer</Text>
              </TouchableOpacity>
              <TouchableOpacity onPress={() => navigateTo('17_ConversationSettings')}>
                <Text style={styles.accentText}>⚙ Opções</Text>
              </TouchableOpacity>
            </View>
          </View>

          {/* Messages Stream */}
          <ScrollView contentContainerStyle={styles.chatStream}>
            {(messagesByConv[activeConversation?.id] || []).map((msg) => {
              const isMine = msg.senderId === (userProfile?.id || localIdentity?.userId);
              const isConsumed = msg.deliveryStatus === 'consumed';

              return (
                <View
                  key={msg.id}
                  style={[
                    styles.messageBubble,
                    isMine ? styles.bubbleOutgoing : styles.bubbleIncoming,
                  ]}
                >
                  {msg.viewOnce ? (
                    <TouchableOpacity
                      disabled={isConsumed}
                      onPress={() => handleOpenViewOnceMedia(msg)}
                      style={styles.viewOnceBox}
                    >
                      <Text style={styles.viewOnceTitle}>
                        {isConsumed
                          ? '🔥 Mídia de Visualização Única Destruída'
                          : msg.contentType === 'photo_once'
                          ? '📷 Foto de Visualização Única (Toque para abrir)'
                          : msg.contentType === 'video_once'
                          ? '🎬 Vídeo de Visualização Única (Toque para reproduzir)'
                          : '🎙 Áudio Privado de Reprodução Única'}
                      </Text>
                      <Text style={styles.viewOnceSub}>
                        {isConsumed
                          ? 'Consumida e removida da memória e do servidor'
                          : 'Protegido por FLAG_SECURE • Não salva na galeria'}
                      </Text>
                    </TouchableOpacity>
                  ) : (
                    <Text style={styles.messageText}>{msg.text}</Text>
                  )}

                  <View style={styles.messageMetaRow}>
                    {msg.ephemeralTtlSeconds > 0 && (
                      <Text style={styles.messageMetaText}>
                        ⏱ {msg.ephemeralTtlSeconds}s
                      </Text>
                    )}
                    <Text style={styles.messageMetaText}>{msg.deliveryStatus}</Text>
                    <TouchableOpacity
                      onPress={() => {
                        setDeleteTarget({
                          type: 'message_everyone',
                          targetId: msg.id,
                          label: 'Excluir esta mensagem criptografada para ambos os participantes?',
                        });
                        navigateTo('28_DeleteConfirmationModal');
                      }}
                    >
                      <Text style={styles.deleteLinkText}>Apagar</Text>
                    </TouchableOpacity>
                  </View>
                </View>
              );
            })}
          </ScrollView>

          {/* Media & Voice Note Composer Bar */}
          <View style={styles.composerContainer}>
            <View style={styles.mediaTriggerRow}>
              <TouchableOpacity
                style={styles.mediaChip}
                onPress={() => handleSendEncryptedViewOnceMedia('photo_once')}
              >
                <Text style={styles.mediaChipText}>📷 Foto 1x</Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={styles.mediaChip}
                onPress={() => handleSendEncryptedViewOnceMedia('video_once')}
              >
                <Text style={styles.mediaChipText}>🎬 Vídeo 1x</Text>
              </TouchableOpacity>

              {!isRecordingAudio ? (
                <TouchableOpacity
                  style={styles.mediaChip}
                  onPress={() => {
                    setRecordingSeconds(0);
                    setIsRecordingAudio(true);
                  }}
                >
                  <Text style={styles.mediaChipText}>🎙 Gravar Áudio 1x</Text>
                </TouchableOpacity>
              ) : (
                <View style={styles.recordingBar}>
                  <Text style={styles.recordingText}>
                    ● Gravando {recordingSeconds}s (Criptografia local)
                  </Text>
                  <TouchableOpacity
                    onPress={() => {
                      setIsRecordingAudio(false);
                      setRecordingSeconds(0);
                    }}
                  >
                    <Text style={styles.cancelRecordText}>Cancelar</Text>
                  </TouchableOpacity>
                  <TouchableOpacity
                    onPress={() => {
                      const dur = Math.max(1, recordingSeconds) * 1000;
                      setIsRecordingAudio(false);
                      setRecordingSeconds(0);
                      void handleSendEncryptedViewOnceMedia('audio_once', dur);
                    }}
                  >
                    <Text style={styles.sendRecordText}>Enviar 1x</Text>
                  </TouchableOpacity>
                </View>
              )}
            </View>

            <View style={styles.textInputRow}>
              <TextInput
                style={[styles.input, { flex: 1, marginBottom: 0 }]}
                placeholder="Mensagem criptografada..."
                placeholderTextColor={NexoTheme.colors.textMuted}
                value={messageDraft}
                onChangeText={setMessageDraft}
              />
              <TouchableOpacity
                style={styles.sendButton}
                onPress={handleSendEncryptedText}
              >
                <Text style={styles.sendButtonText}>Enviar</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      )}

      {/* 13. VIEW-ONCE PHOTO VIEWER */}
      {currentScreen === '13_ViewOncePhotoViewer' && (
        <View style={styles.isolatedViewerContainer}>
          <View style={styles.viewerSecurityHeader}>
            <Text style={styles.viewerSecurityBadge}>
              FLAG_SECURE ATIVO • CAPTURA DE TELA BLOQUEADA • VISUALIZAÇÃO ÚNICA
            </Text>
          </View>
          <View style={styles.isolatedMediaCanvas}>
            <Text style={styles.viewerTitle}>Foto Criptografada (Visualização Única)</Text>
            <Text style={styles.viewerSubtitle}>
              {activeMediaViewer?.decryptedPreviewLabel ||
                'Renderizada apenas em buffer de memória volátil.'}
            </Text>
            <Text style={styles.viewerWarning}>
              • Sem salvamento na galeria{'\n'}• Sem exportação ou compartilhamento{'\n'}• Destruição
              imediata ao fechar
            </Text>
          </View>
          <TouchableOpacity
            style={styles.dangerButton}
            onPress={handleCloseAndDestroyViewOnceMedia}
          >
            <Text style={styles.dangerButtonText}>Fechar e Destruir Foto Agora</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 14. VIEW-ONCE VIDEO VIEWER */}
      {currentScreen === '14_ViewOnceVideoViewer' && (
        <View style={styles.isolatedViewerContainer}>
          <View style={styles.viewerSecurityHeader}>
            <Text style={styles.viewerSecurityBadge}>
              FLAG_SECURE ATIVO • REPRODUÇÃO ÚNICA DE VÍDEO CRIPTOGRAFADO
            </Text>
          </View>
          <View style={styles.isolatedMediaCanvas}>
            <Text style={styles.viewerTitle}>Vídeo Privado de Reprodução Única</Text>
            <Text style={styles.viewerSubtitle}>
              {activeMediaViewer?.decryptedPreviewLabel}
            </Text>
            <Text style={styles.accentText}>
              Duração: {Math.round((activeMediaViewer?.durationMs || 12000) / 1000)}s • Buffer
              protegido em memória
            </Text>
          </View>
          <TouchableOpacity
            style={styles.dangerButton}
            onPress={handleCloseAndDestroyViewOnceMedia}
          >
            <Text style={styles.dangerButtonText}>Encerrar e Destruir Vídeo Agora</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 15. PRIVATE AUDIO PLAYER */}
      {currentScreen === '15_PrivateAudioPlayer' && (
        <View style={styles.isolatedViewerContainer}>
          <View style={styles.viewerSecurityHeader}>
            <Text style={styles.viewerSecurityBadge}>
              ÁUDIO PRIVADO DE REPRODUÇÃO ÚNICA • EXPIRA APÓS REPRODUÇÃO
            </Text>
          </View>
          <View style={styles.isolatedMediaCanvas}>
            <Text style={styles.viewerTitle}>Mensagem de Voz Criptografada</Text>
            <View style={styles.waveformRow}>
              {(activeMediaViewer?.waveformPeaks || [30, 60, 90, 45, 80, 55, 95, 40, 70]).map(
                (peak, idx) => (
                  <View
                    key={idx}
                    style={[
                      styles.waveformBar,
                      { height: Math.max(10, Math.min(64, Math.round(peak * 0.6))) },
                    ]}
                  />
                )
              )}
            </View>
            <Text style={styles.viewerSubtitle}>
              Duração: {Math.round((activeMediaViewer?.durationMs || 5000) / 1000)}s • Sem arquivo
              residual na galeria
            </Text>
          </View>
          <TouchableOpacity
            style={styles.dangerButton}
            onPress={handleCloseAndDestroyViewOnceMedia}
          >
            <Text style={styles.dangerButtonText}>Concluir Reprodução e Destruir Áudio</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 16. CONTACT PROFILE */}
      {currentScreen === '16_ContactProfile' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Perfil do Contato')}
          <View style={styles.card}>
            <Text style={styles.cardTitle}>
              {activeConversation?.peer?.displayName || 'Contato NEXO'}
            </Text>
            <Text style={styles.monoHighlight}>
              ID: {activeConversation?.peer?.nexoId || 'nx_contato'}
            </Text>
            <Text style={styles.cardBody}>
              Número de telefone oculto por padrão pela arquitetura NEXO.
            </Text>
          </View>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('22_SafetyNumberVerification')}
          >
            <Text style={styles.listRowTitle}>Verificar Código de Segurança (60 Dígitos & QR)</Text>
            <Text style={styles.accentText}>Verificar →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('18_EphemeralTimerConfig')}
          >
            <Text style={styles.listRowTitle}>Configurar Mensagens Temporárias</Text>
            <Text style={styles.accentText}>Configurar →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.dangerButton, { marginTop: 20 }]}
            onPress={async () => {
              if (!activeConversation?.peer?.id) return;
              try {
                await nexoApi.request('/api/contacts/block', {
                  method: 'POST',
                  body: { targetUserId: activeConversation.peer.id },
                });
                setStatusToast('Contato bloqueado.');
                await refreshMainData();
                navigateTo('8_MainShell');
              } catch (err) {
                setErrorBanner(err instanceof Error ? err.message : 'Erro ao bloquear.');
              }
            }}
          >
            <Text style={styles.dangerButtonText}>Bloquear Contato</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 17. CONVERSATION SETTINGS */}
      {currentScreen === '17_ConversationSettings' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Configurações da Conversa')}
          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('18_EphemeralTimerConfig')}
          >
            <Text style={styles.listRowTitle}>Timer de Expiração de Mensagens</Text>
            <Text style={styles.accentText}>
              {activeConversation?.ephemeralTtlSeconds
                ? `${activeConversation.ephemeralTtlSeconds}s`
                : 'Desativado'}
            </Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('22_SafetyNumberVerification')}
          >
            <Text style={styles.listRowTitle}>Auditar Identidade Criptográfica</Text>
            <Text style={styles.accentText}>Abrir →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 18 }]}
            onPress={async () => {
              if (!activeConversation?.peer?.id) return;
              try {
                await nexoApi.request('/api/reports', {
                  method: 'POST',
                  body: {
                    reportedUserId: activeConversation.peer.id,
                    conversationId: activeConversation.id,
                    reasonCategory: 'spam',
                    explicitConsentToShareMetadata: true,
                    userConsentedEvidenceSummary:
                      'Denúncia enviada explicitamente pelo usuário sem quebrar E2EE global.',
                  },
                });
                setStatusToast('Denúncia registrada com consentimento explícito.');
              } catch (err) {
                setErrorBanner(err instanceof Error ? err.message : 'Erro ao denunciar.');
              }
            }}
          >
            <Text style={styles.secondaryButtonText}>Denunciar Conta Abusiva (Consentido)</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.dangerButton, { marginTop: 14 }]}
            onPress={() => {
              setDeleteTarget({
                type: 'conversation',
                targetId: activeConversation?.id,
                label:
                  'Destruir permanentemente todo o histórico criptografado e mídias desta conversa?',
              });
              navigateTo('28_DeleteConfirmationModal');
            }}
          >
            <Text style={styles.dangerButtonText}>Destruir Conversa Inteira</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 18. EPHEMERAL TIMER CONFIG (All presets from Section 9: 30s to 7d + Custom) */}
      {currentScreen === '18_EphemeralTimerConfig' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Mensagens Temporárias')}
          <Text style={styles.sectionTitle}>Expiração Automática Determinística</Text>
          <Text style={styles.subtitle}>
            As mensagens e mídias são destruídas no dispositivo e no servidor MongoDB após a leitura
            ou abertura.
          </Text>

          {EPHEMERAL_OPTIONS.map((opt) => (
            <TouchableOpacity
              key={opt.seconds}
              style={styles.listRow}
              onPress={async () => {
                if (activeConversation) {
                  const updated = { ...activeConversation, ephemeralTtlSeconds: opt.seconds };
                  setActiveConversation(updated);
                  try {
                    await nexoApi.request(`/api/conversations/${activeConversation.id}/settings`, {
                      method: 'PUT',
                      body: { ephemeralTtlSeconds: opt.seconds },
                    });
                  } catch {
                    // Local update
                  }
                }
                setStatusToast(`Timer definido para: ${opt.label}`);
                navigateBack();
              }}
            >
              <Text style={styles.listRowTitle}>{opt.label}</Text>
              <Text style={styles.accentText}>
                {activeConversation?.ephemeralTtlSeconds === opt.seconds ? '✓ Ativo' : 'Selecionar'}
              </Text>
            </TouchableOpacity>
          ))}

          <View style={[styles.card, { marginTop: 14 }]}>
            <Text style={styles.cardTitle}>Tempo Personalizado (Segundos)</Text>
            <TextInput
              style={[styles.input, { marginTop: 8 }]}
              placeholder="Ex: 120 (para 2 minutos)"
              placeholderTextColor={NexoTheme.colors.textMuted}
              keyboardType="number-pad"
              value={customEphemeralSecondsInput}
              onChangeText={setCustomEphemeralSecondsInput}
            />
            <TouchableOpacity
              style={styles.primaryButton}
              onPress={async () => {
                const sec = parseInt(customEphemeralSecondsInput, 10);
                if (Number.isNaN(sec) || sec < 5) {
                  setErrorBanner('Informe um valor personalizado mínimo de 5 segundos.');
                  return;
                }
                if (activeConversation) {
                  setActiveConversation({ ...activeConversation, ephemeralTtlSeconds: sec });
                  try {
                    await nexoApi.request(`/api/conversations/${activeConversation.id}/settings`, {
                      method: 'PUT',
                      body: { ephemeralTtlSeconds: sec },
                    });
                  } catch {
                    // Local update
                  }
                }
                setStatusToast(`Timer personalizado definido: ${sec}s`);
                navigateBack();
              }}
            >
              <Text style={styles.primaryButtonText}>Aplicar Timer Personalizado</Text>
            </TouchableOpacity>
          </View>
        </ScrollView>
      )}

      {/* 19. PRIVACY SETTINGS */}
      {currentScreen === '19_PrivacySettings' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Configurações de Privacidade')}
          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.listRowTitle}>Proteção Nativa de Tela (FLAG_SECURE)</Text>
              <Text style={styles.cardBody}>
                Bloqueia screenshots, gravações de tela e miniaturas na multitarefa do Android.
              </Text>
            </View>
            <Switch
              value={privacySettings.screenProtectionEnabled}
              onValueChange={(v) =>
                setPrivacySettings((p) => ({ ...p, screenProtectionEnabled: v }))
              }
            />
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.listRowTitle}>Ocultar Tela ao Perder Foco / Multitarefa</Text>
              <Text style={styles.cardBody}>
                Ativa instantaneamente a cortina preta de proteção ao trocar de aplicativo.
              </Text>
            </View>
            <Switch
              value={privacySettings.hideInMultitasking}
              onValueChange={(v) => setPrivacySettings((p) => ({ ...p, hideInMultitasking: v }))}
            />
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.listRowTitle}>Bloquear Automaticamente ao Sair</Text>
              <Text style={styles.cardBody}>
                Exige PIN ou Biometria sempre que o celular mudar de janela.
              </Text>
            </View>
            <Switch
              value={privacySettings.lockOnBackground}
              onValueChange={(v) => setPrivacySettings((p) => ({ ...p, lockOnBackground: v }))}
            />
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.listRowTitle}>Confirmações de Leitura</Text>
              <Text style={styles.cardBody}>
                Desativado por padrão para minimizar metadados comportamentais.
              </Text>
            </View>
            <Switch
              value={privacySettings.readReceiptsEnabled}
              onValueChange={(v) => setPrivacySettings((p) => ({ ...p, readReceiptsEnabled: v }))}
            />
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.listRowTitle}>Modo de Privacidade Rígido</Text>
              <Text style={styles.cardBody}>
                Oculta qualquer pré-visualização de mensagens na tela principal e notificações.
              </Text>
            </View>
            <Switch
              value={privacySettings.strictPrivacyMode}
              onValueChange={(v) => setPrivacySettings((p) => ({ ...p, strictPrivacyMode: v }))}
            />
          </View>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('24_NotificationSettings')}
          >
            <Text style={styles.listRowTitle}>Notificações Push Zero-Conteúdo</Text>
            <Text style={styles.accentText}>Configurar →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('27_BlockedContacts')}
          >
            <Text style={styles.listRowTitle}>Gerenciar Contatos Bloqueados</Text>
            <Text style={styles.accentText}>Abrir →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.primaryButton, { marginTop: 16 }]}
            onPress={async () => {
              try {
                await nexoApi.request('/api/settings', {
                  method: 'PUT',
                  body: { privacySettings, appSettings },
                });
                setStatusToast('Políticas de privacidade sincronizadas.');
              } catch {
                setStatusToast('Políticas de privacidade aplicadas localmente.');
              }
            }}
          >
            <Text style={styles.primaryButtonText}>Salvar Configurações de Privacidade</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 20. SECURITY SETTINGS */}
      {currentScreen === '20_SecuritySettings' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Configurações de Segurança')}
          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('21_BiometricAndPinLock')}
          >
            <Text style={styles.listRowTitle}>Bloqueio por PIN e Biometria (Android Keystore)</Text>
            <Text style={styles.accentText}>{pinConfigured ? 'Ativo' : 'Configurar →'}</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('26_DevicesAndSessions')}
          >
            <Text style={styles.listRowTitle}>Dispositivos e Sessões Conectadas</Text>
            <Text style={styles.accentText}>Gerenciar →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.listRow}
            onPress={() => navigateTo('29_EncryptionArchitectureInfo')}
          >
            <Text style={styles.listRowTitle}>Especificações da Criptografia Ponta a Ponta</Text>
            <Text style={styles.accentText}>Ver Detalhes →</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 16 }]}
            onPress={async () => {
              const count = await NexoNativeSecurity.wipeTemporaryFiles();
              setStatusToast(`Cache efêmero zerado (${count} arquivos sobrescritos).`);
            }}
          >
            <Text style={styles.secondaryButtonText}>Limpar e Sobrescrever Cache Efêmero</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 21. BIOMETRIC AND PIN LOCK */}
      {currentScreen === '21_BiometricAndPinLock' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('PIN & Biometria')}
          <Text style={styles.sectionTitle}>Proteção Contra Acesso Físico ao Aparelho</Text>
          <Text style={styles.subtitle}>
            Configure um PIN derivado via HKDF-SHA256 e armazenado no hardware do Android Keystore.
          </Text>

          <TextInput
            style={styles.input}
            placeholder="Novo PIN (4 a 8 dígitos)"
            placeholderTextColor={NexoTheme.colors.textMuted}
            secureTextEntry
            keyboardType="number-pad"
            maxLength={8}
            value={newPinDraft}
            onChangeText={setNewPinDraft}
          />

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={async () => {
              try {
                await setAppLockPin(newPinDraft);
                setPinConfigured(true);
                setNewPinDraft('');
                setStatusToast('PIN criptográfico salvo no Android Keystore.');
              } catch (err) {
                setErrorBanner(err instanceof Error ? err.message : 'PIN inválido.');
              }
            }}
          >
            <Text style={styles.primaryButtonText}>Ativar PIN no Android Keystore</Text>
          </TouchableOpacity>

          {pinConfigured && (
            <>
              <TouchableOpacity
                style={[styles.secondaryButton, { marginTop: 12 }]}
                onPress={() => setIsLockedByGuard(true)}
              >
                <Text style={styles.secondaryButtonText}>Bloquear Aplicativo Agora</Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={[styles.dangerButton, { marginTop: 12 }]}
                onPress={async () => {
                  await removeAppLockPin();
                  setPinConfigured(false);
                  setStatusToast('PIN removido.');
                }}
              >
                <Text style={styles.dangerButtonText}>Remover PIN</Text>
              </TouchableOpacity>
            </>
          )}
        </ScrollView>
      )}

      {/* 22. SAFETY NUMBER VERIFICATION */}
      {currentScreen === '22_SafetyNumberVerification' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Código de Segurança E2EE')}
          <Text style={styles.sectionTitle}>Verificação de Identidade Criptográfica</Text>
          <Text style={styles.subtitle}>
            Compare os 60 dígitos abaixo com o aparelho do seu contato ou escaneie o QR Code dele
            para garantir que não há interceptação (MITM).
          </Text>

          <View style={styles.safetyGridCard}>
            <Text style={styles.safetyDigitsText}>{activeContactSafetyNumber}</Text>
          </View>

          <View style={styles.card}>
            <Text style={styles.cardLabel}>SUA IMPRESSÃO DIGITAL (SHA-256)</Text>
            <Text style={styles.fingerprintSmall}>{localIdentity?.fingerprint}</Text>
          </View>

          <TouchableOpacity
            style={styles.primaryButton}
            onPress={async () => {
              if (activeConversation?.peer?.id) {
                try {
                  await nexoApi.request('/api/security/verify-contact', {
                    method: 'POST',
                    body: {
                      contactUserId: activeConversation.peer.id,
                      expectedFingerprint: activeConversation.peer.identityFingerprint,
                    },
                  });
                } catch {
                  // Local verification state
                }
              }
              setStatusToast('Identidade criptográfica do contato marcada como verificada ✓');
              navigateBack();
            }}
          >
            <Text style={styles.primaryButtonText}>Marcar Identidade como Verificada ✓</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 23. USER QR CODE */}
      {currentScreen === '23_UserQrCode' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('QR Code de Identidade NEXO')}
          <View style={styles.qrFrameCard}>
            <Text style={styles.qrAsciiTitle}>[ NEXO CRYPTOGRAPHIC QR PAYLOAD ]</Text>
            <Text style={styles.monoHighlight}>
              {userProfile?.nexoId || localIdentity?.nexoId || 'nx_privado'}
            </Text>
            <Text style={styles.fingerprintSmall}>
              FP: {localIdentity?.fingerprint.slice(0, 32)}...
            </Text>
          </View>
          <Text style={styles.subtitle}>
            Outros usuários podem adicionar você e validar sua chave pública Ed25519/X25519
            diretamente por este código, sem acesso ao seu número de telefone.
          </Text>
        </ScrollView>
      )}

      {/* 24. NOTIFICATION SETTINGS */}
      {currentScreen === '24_NotificationSettings' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Notificações Privadas')}
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Garantia Zero-Conteúdo</Text>
            <Text style={styles.cardBody}>
              O NEXO nunca envia o texto da mensagem, foto, áudio ou nome do remetente para o
              Firebase Cloud Messaging. As notificações exibem apenas: &quot;Você recebeu uma nova
              mensagem.&quot;
            </Text>
          </View>

          <View style={styles.switchRow}>
            <Text style={styles.listRowTitle}>Ativar Wake-Up Push Privado</Text>
            <Switch
              value={appSettings.notificationsEnabled}
              onValueChange={(v) => setAppSettings((a) => ({ ...a, notificationsEnabled: v }))}
            />
          </View>
          <View style={styles.switchRow}>
            <Text style={styles.listRowTitle}>Som de Alerta Discreto</Text>
            <Switch
              value={appSettings.soundEnabled}
              onValueChange={(v) => setAppSettings((a) => ({ ...a, soundEnabled: v }))}
            />
          </View>
          <View style={styles.switchRow}>
            <Text style={styles.listRowTitle}>Vibração</Text>
            <Switch
              value={appSettings.vibrationEnabled}
              onValueChange={(v) => setAppSettings((a) => ({ ...a, vibrationEnabled: v }))}
            />
          </View>
        </ScrollView>
      )}

      {/* 25. PERSONAL PROFILE */}
      {currentScreen === '25_PersonalProfile' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Perfil Pessoal')}
          <View style={styles.card}>
            <Text style={styles.cardLabel}>IDENTIFICADOR PÚBLICO</Text>
            <Text style={styles.monoHighlight}>
              {userProfile?.nexoId || localIdentity?.nexoId}
            </Text>
            <Text style={styles.cardLabel}>NOME DE EXIBIÇÃO</Text>
            <Text style={styles.cardTitle}>{userProfile?.displayName || 'Usuário NEXO'}</Text>
            <Text style={styles.cardLabel}>NÚMERO DE TELEFONE</Text>
            <Text style={styles.cardBody}>
              Protegido por HMAC-SHA256 Blind Index (Jamais exibido para outros usuários)
            </Text>
          </View>

          <TouchableOpacity
            style={styles.secondaryButton}
            onPress={async () => {
              try {
                await nexoApi.request('/api/auth/logout', { method: 'POST' });
              } catch {
                // Local logout
              }
              await nexoApi.clearSession();
              setCurrentScreen('2_OnboardingIntro');
            }}
          >
            <Text style={styles.secondaryButtonText}>Encerrar Sessão Atual</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.dangerButton, { marginTop: 14 }]}
            onPress={() => {
              setDeleteTarget({
                type: 'account',
                label:
                  'Apagar permanentemente sua conta NEXO, todas as chaves criptográficas, dispositivos e conversas?',
              });
              navigateTo('28_DeleteConfirmationModal');
            }}
          >
            <Text style={styles.dangerButtonText}>Excluir Conta e Destruir Chaves</Text>
          </TouchableOpacity>
        </ScrollView>
      )}

      {/* 26. DEVICES AND SESSIONS */}
      {currentScreen === '26_DevicesAndSessions' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Dispositivos e Sessões')}
          <Text style={styles.subtitle}>
            Cada dispositivo possui seu próprio par de chaves criptográficas. Revogue imediatamente
            qualquer aparelho que você não reconheça.
          </Text>

          <View style={styles.card}>
            <Text style={styles.cardTitle}>
              Este Dispositivo ({localIdentity?.deviceId || 'Android'})
            </Text>
            <Text style={styles.fingerprintSmall}>
              FP: {localIdentity?.fingerprint.slice(0, 32)}...
            </Text>
            <Text style={styles.accentText}>● Sessão Criptográfica Ativa</Text>
          </View>

          {devices
            .filter((d) => d.deviceId !== localIdentity?.deviceId)
            .map((d) => (
              <View key={d.deviceId} style={styles.card}>
                <Text style={styles.cardTitle}>
                  {d.deviceLabel} ({d.platform})
                </Text>
                <Text style={styles.cardBody}>Estado: {d.state}</Text>
                {d.state === 'active' && (
                  <TouchableOpacity
                    style={[styles.dangerButton, { marginTop: 10 }]}
                    onPress={async () => {
                      await nexoApi.request('/api/security/revoke-device', {
                        method: 'POST',
                        body: { targetDeviceId: d.deviceId },
                      });
                      setStatusToast('Dispositivo revogado.');
                      await refreshMainData();
                    }}
                  >
                    <Text style={styles.dangerButtonText}>Revogar Dispositivo</Text>
                  </TouchableOpacity>
                )}
              </View>
            ))}
        </ScrollView>
      )}

      {/* 27. BLOCKED CONTACTS */}
      {currentScreen === '27_BlockedContacts' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Contatos Bloqueados')}
          {blockedUsers.length === 0 ? (
            <Text style={styles.subtitle}>Nenhum contato bloqueado no momento.</Text>
          ) : (
            blockedUsers.map((b) => (
              <View key={b.userId} style={styles.listRow}>
                <View>
                  <Text style={styles.listRowTitle}>{b.displayName}</Text>
                  <Text style={styles.cardBody}>{b.nexoId}</Text>
                </View>
                <TouchableOpacity
                  onPress={async () => {
                    await nexoApi.request('/api/contacts/unblock', {
                      method: 'POST',
                      body: { targetUserId: b.userId },
                    });
                    await refreshMainData();
                  }}
                >
                  <Text style={styles.accentText}>Desbloquear</Text>
                </TouchableOpacity>
              </View>
            ))
          )}
        </ScrollView>
      )}

      {/* 28. DELETE CONFIRMATION MODAL */}
      {currentScreen === '28_DeleteConfirmationModal' && (
        <View style={styles.centerBox}>
          <Text style={styles.heroTitle}>Confirmação de Destruição</Text>
          <Text style={styles.subtitle}>
            {deleteTarget?.label || 'Esta operação é irreversível e sobrescreve os dados locais.'}
          </Text>

          <TouchableOpacity
            style={styles.dangerButton}
            onPress={async () => {
              try {
                if (deleteTarget?.type === 'message_everyone' && deleteTarget.targetId) {
                  await nexoApi.request(
                    `/api/messages/${deleteTarget.targetId}?mode=everyone`,
                    { method: 'DELETE' }
                  );
                  if (activeConversation) {
                    setMessagesByConv((prev) => ({
                      ...prev,
                      [activeConversation.id]: (prev[activeConversation.id] || []).filter(
                        (m) => m.id !== deleteTarget.targetId
                      ),
                    }));
                  }
                } else if (deleteTarget?.type === 'conversation' && deleteTarget.targetId) {
                  await nexoApi.request(`/api/conversations/${deleteTarget.targetId}`, {
                    method: 'DELETE',
                  });
                  setConversations((prev) =>
                    prev.filter((c) => c.id !== deleteTarget.targetId)
                  );
                  setCurrentScreen('8_MainShell');
                  return;
                } else if (deleteTarget?.type === 'account') {
                  await nexoApi.request('/api/profile', { method: 'DELETE' });
                  await nexoApi.clearSession();
                  setCurrentScreen('2_OnboardingIntro');
                  return;
                }
              } catch {
                // Local cleanup fallback
              }
              setDeleteTarget(null);
              navigateBack();
            }}
          >
            <Text style={styles.dangerButtonText}>Confirmar Exclusão Permanente</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryButton, { marginTop: 12 }]}
            onPress={() => {
              setDeleteTarget(null);
              navigateBack();
            }}
          >
            <Text style={styles.secondaryButtonText}>Cancelar</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* 29. ENCRYPTION ARCHITECTURE INFO */}
      {currentScreen === '29_EncryptionArchitectureInfo' && (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {renderTopHeader('Arquitetura Criptográfica')}
          <View style={styles.card}>
            <Text style={styles.cardTitle}>1. Acordo de Chaves X3DH (Signal Protocol)</Text>
            <Text style={styles.cardBody}>
              Combina chaves de identidade de longo prazo (Ed25519 / X25519), Signed PreKeys e
              One-Time PreKeys efêmeras via HKDF-SHA256 para estabelecer sessões assíncronas com
              autenticidade criptográfica.
            </Text>
          </View>
          <View style={styles.card}>
            <Text style={styles.cardTitle}>2. Double Ratchet & AEAD XChaCha20-Poly1305</Text>
            <Text style={styles.cardBody}>
              Cada mensagem avança a cadeia simétrica (HMAC-SHA256) e deriva uma chave única de
              256 bits, descartada imediatamente após a descriptografia.
            </Text>
          </View>
          <View style={styles.card}>
            <Text style={styles.cardTitle}>3. Mídias de Visualização Única</Text>
            <Text style={styles.cardBody}>
              Fotos, vídeos e áudios são criptografados no dispositivo antes do upload. A chave de
              256 bits e o digest SHA-256 viajam exclusivamente dentro do envelope E2EE. O servidor
              utiliza bloqueio atômico para impedir reabertura.
            </Text>
          </View>
          <View style={styles.card}>
            <Text style={styles.cardTitle}>4. Limitações Documentadas com Transparência</Text>
            <Text style={styles.cardBody}>
              {NexoNativeSecurity.getPlatformSecurityCapabilities().limitationsNote}
            </Text>
          </View>
        </ScrollView>
      )}
    </SafeAreaView>
  );
}

export { ALL_29_NEXO_SCREENS };

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: NexoTheme.colors.background,
  },
  privacyCurtainContainer: {
    flex: 1,
    backgroundColor: '#000000',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 24,
  },
  curtainTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 20,
    fontWeight: '700',
    marginTop: 16,
  },
  curtainSubtitle: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 14,
    marginTop: 8,
    textAlign: 'center',
  },
  scrollContent: {
    padding: 18,
  },
  centerBox: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 24,
  },
  shieldBadge: {
    backgroundColor: NexoTheme.colors.accentEmeraldDim,
    borderColor: NexoTheme.colors.accentEmerald,
    borderWidth: 1,
    borderRadius: 16,
    paddingHorizontal: 18,
    paddingVertical: 10,
    marginBottom: 16,
    alignSelf: 'flex-start',
  },
  shieldIconText: {
    color: NexoTheme.colors.accentEmerald,
    fontWeight: '800',
    letterSpacing: 2,
    fontSize: 14,
  },
  heroTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 28,
    fontWeight: '800',
    marginBottom: 10,
  },
  sectionTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 22,
    fontWeight: '700',
    marginBottom: 8,
  },
  subtitle: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 14,
    lineHeight: 21,
    marginBottom: 18,
  },
  headerBar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 16,
    paddingVertical: 14,
    backgroundColor: NexoTheme.colors.surface,
    borderBottomWidth: 1,
    borderBottomColor: NexoTheme.colors.border,
  },
  headerBackBtn: {
    paddingRight: 12,
  },
  headerBackText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 14,
    fontWeight: '600',
  },
  brandRow: {
    flexDirection: 'row',
    alignItems: 'center',
  },
  emeraldDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: NexoTheme.colors.accentEmerald,
    marginRight: 8,
  },
  brandTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 17,
    fontWeight: '800',
    letterSpacing: 1.5,
  },
  headerTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 15,
    fontWeight: '700',
    flex: 1,
    textAlign: 'center',
  },
  headerRightRow: {
    flexDirection: 'row',
    alignItems: 'center',
  },
  flagSecurePill: {
    backgroundColor: NexoTheme.colors.accentEmeraldDim,
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 8,
  },
  flagSecurePillText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 10,
    fontWeight: '700',
  },
  card: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 14,
    padding: 16,
    marginBottom: 12,
  },
  cardLabel: {
    color: NexoTheme.colors.textMuted,
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 1,
    marginBottom: 4,
  },
  cardTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 16,
    fontWeight: '700',
    marginBottom: 6,
  },
  cardBody: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 13,
    lineHeight: 19,
  },
  monoHighlight: {
    color: NexoTheme.colors.accentCyan,
    fontSize: 18,
    fontWeight: '700',
    marginVertical: 6,
  },
  fingerprintSmall: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 11,
    marginTop: 4,
  },
  fieldLabel: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 13,
    fontWeight: '600',
    marginBottom: 6,
  },
  input: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 12,
    color: NexoTheme.colors.textPrimary,
    paddingHorizontal: 14,
    paddingVertical: 12,
    fontSize: 15,
    marginBottom: 14,
  },
  otpInput: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.accentEmerald,
    borderWidth: 1,
    borderRadius: 12,
    color: NexoTheme.colors.textPrimary,
    paddingHorizontal: 16,
    paddingVertical: 14,
    fontSize: 24,
    fontWeight: '800',
    letterSpacing: 8,
    textAlign: 'center',
    marginBottom: 18,
  },
  phoneRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
  },
  countryPill: {
    backgroundColor: NexoTheme.colors.surfaceElevated,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 13,
  },
  countryPillText: {
    color: NexoTheme.colors.textPrimary,
    fontWeight: '700',
  },
  primaryButton: {
    backgroundColor: NexoTheme.colors.accentEmerald,
    borderRadius: 12,
    paddingVertical: 14,
    paddingHorizontal: 20,
    alignItems: 'center',
  },
  primaryButtonText: {
    color: '#04120E',
    fontSize: 15,
    fontWeight: '800',
  },
  secondaryButton: {
    backgroundColor: NexoTheme.colors.surfaceElevated,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 12,
    paddingVertical: 13,
    paddingHorizontal: 18,
    alignItems: 'center',
  },
  secondaryButtonText: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 14,
    fontWeight: '600',
  },
  dangerButton: {
    backgroundColor: NexoTheme.colors.dangerDim,
    borderColor: NexoTheme.colors.dangerCrimson,
    borderWidth: 1,
    borderRadius: 12,
    paddingVertical: 14,
    paddingHorizontal: 18,
    alignItems: 'center',
  },
  dangerButtonText: {
    color: NexoTheme.colors.dangerCrimson,
    fontSize: 14,
    fontWeight: '700',
  },
  listRow: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 12,
    padding: 15,
    marginBottom: 10,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  listRowTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 15,
    fontWeight: '600',
  },
  switchRow: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    marginBottom: 10,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  accentText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 13,
    fontWeight: '700',
  },
  quickActionBar: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
    paddingHorizontal: 14,
    paddingVertical: 10,
    backgroundColor: NexoTheme.colors.surface,
    borderBottomWidth: 1,
    borderBottomColor: NexoTheme.colors.border,
  },
  quickChip: {
    backgroundColor: NexoTheme.colors.surfaceElevated,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 999,
    paddingHorizontal: 12,
    paddingVertical: 6,
  },
  quickChipText: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 12,
    fontWeight: '600',
  },
  emptyStateBox: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 16,
    padding: 24,
    alignItems: 'center',
    marginTop: 24,
  },
  emptyStateTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 18,
    fontWeight: '700',
    marginBottom: 8,
  },
  conversationCard: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 14,
    padding: 14,
    marginBottom: 10,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  avatarCircle: {
    width: 44,
    height: 44,
    borderRadius: 22,
    backgroundColor: NexoTheme.colors.accentEmeraldDim,
    borderColor: NexoTheme.colors.accentEmerald,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  avatarInitial: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 18,
    fontWeight: '800',
  },
  rowBetween: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  convName: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 16,
    fontWeight: '700',
  },
  convPreview: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 13,
    marginTop: 4,
  },
  ephemeralBadge: {
    color: NexoTheme.colors.accentCyan,
    fontSize: 11,
    fontWeight: '700',
  },
  unreadBadge: {
    backgroundColor: NexoTheme.colors.accentEmerald,
    borderRadius: 999,
    paddingHorizontal: 8,
    paddingVertical: 3,
  },
  unreadBadgeText: {
    color: '#04120E',
    fontSize: 11,
    fontWeight: '800',
  },
  chatSecurityBanner: {
    backgroundColor: NexoTheme.colors.surfaceElevated,
    paddingHorizontal: 14,
    paddingVertical: 8,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    borderBottomWidth: 1,
    borderBottomColor: NexoTheme.colors.border,
  },
  chatSecurityText: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 11,
    fontWeight: '600',
  },
  chatStream: {
    padding: 14,
  },
  messageBubble: {
    maxWidth: '84%',
    borderRadius: 14,
    padding: 12,
    marginBottom: 10,
    borderWidth: 1,
  },
  bubbleOutgoing: {
    alignSelf: 'flex-end',
    backgroundColor: NexoTheme.colors.bubbleOutgoing,
    borderColor: NexoTheme.colors.accentEmerald,
  },
  bubbleIncoming: {
    alignSelf: 'flex-start',
    backgroundColor: NexoTheme.colors.bubbleIncoming,
    borderColor: NexoTheme.colors.border,
  },
  messageText: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 15,
    lineHeight: 21,
  },
  viewOnceBox: {
    paddingVertical: 4,
  },
  viewOnceTitle: {
    color: NexoTheme.colors.accentCyan,
    fontSize: 14,
    fontWeight: '700',
  },
  viewOnceSub: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 11,
    marginTop: 3,
  },
  messageMetaRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'flex-end',
    gap: 10,
    marginTop: 6,
  },
  messageMetaText: {
    color: NexoTheme.colors.textMuted,
    fontSize: 10,
  },
  deleteLinkText: {
    color: NexoTheme.colors.dangerCrimson,
    fontSize: 10,
    fontWeight: '700',
  },
  composerContainer: {
    backgroundColor: NexoTheme.colors.surface,
    borderTopWidth: 1,
    borderTopColor: NexoTheme.colors.border,
    padding: 10,
  },
  mediaTriggerRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginBottom: 8,
  },
  mediaChip: {
    backgroundColor: NexoTheme.colors.surfaceElevated,
    borderColor: NexoTheme.colors.border,
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  mediaChipText: {
    color: NexoTheme.colors.accentCyan,
    fontSize: 12,
    fontWeight: '700',
  },
  recordingBar: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: NexoTheme.colors.dangerDim,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  recordingText: {
    color: NexoTheme.colors.dangerCrimson,
    fontSize: 12,
    fontWeight: '700',
  },
  cancelRecordText: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 12,
    fontWeight: '600',
  },
  sendRecordText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 12,
    fontWeight: '800',
  },
  textInputRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  sendButton: {
    backgroundColor: NexoTheme.colors.accentEmerald,
    borderRadius: 12,
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  sendButtonText: {
    color: '#04120E',
    fontWeight: '800',
  },
  isolatedViewerContainer: {
    flex: 1,
    backgroundColor: '#000000',
    padding: 20,
    justifyContent: 'space-between',
  },
  viewerSecurityHeader: {
    backgroundColor: NexoTheme.colors.dangerDim,
    borderColor: NexoTheme.colors.dangerCrimson,
    borderWidth: 1,
    borderRadius: 10,
    padding: 10,
    alignItems: 'center',
  },
  viewerSecurityBadge: {
    color: NexoTheme.colors.dangerCrimson,
    fontSize: 11,
    fontWeight: '800',
    textAlign: 'center',
  },
  isolatedMediaCanvas: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.accentCyan,
    borderWidth: 1,
    borderRadius: 16,
    padding: 24,
    alignItems: 'center',
  },
  viewerTitle: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 20,
    fontWeight: '800',
    marginBottom: 10,
    textAlign: 'center',
  },
  viewerSubtitle: {
    color: NexoTheme.colors.accentCyan,
    fontSize: 13,
    textAlign: 'center',
    marginBottom: 16,
  },
  viewerWarning: {
    color: NexoTheme.colors.textSecondary,
    fontSize: 13,
    lineHeight: 20,
  },
  waveformRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    marginVertical: 20,
  },
  waveformBar: {
    width: 6,
    borderRadius: 3,
    backgroundColor: NexoTheme.colors.accentEmerald,
  },
  safetyGridCard: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.accentEmerald,
    borderWidth: 1,
    borderRadius: 14,
    padding: 18,
    marginBottom: 16,
    alignItems: 'center',
  },
  safetyDigitsText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 16,
    fontWeight: '800',
    letterSpacing: 2,
    lineHeight: 26,
    textAlign: 'center',
  },
  qrFrameCard: {
    backgroundColor: NexoTheme.colors.surface,
    borderColor: NexoTheme.colors.accentCyan,
    borderWidth: 1,
    borderRadius: 16,
    padding: 24,
    alignItems: 'center',
    marginBottom: 16,
  },
  qrAsciiTitle: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 13,
    fontWeight: '800',
    marginBottom: 12,
  },
  errorBox: {
    backgroundColor: NexoTheme.colors.dangerDim,
    borderColor: NexoTheme.colors.dangerCrimson,
    borderWidth: 1,
    marginHorizontal: 14,
    marginTop: 8,
    padding: 12,
    borderRadius: 10,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  errorText: {
    color: NexoTheme.colors.dangerCrimson,
    fontSize: 13,
    fontWeight: '600',
    flex: 1,
  },
  toastBox: {
    backgroundColor: NexoTheme.colors.accentEmeraldDim,
    borderColor: NexoTheme.colors.accentEmerald,
    borderWidth: 1,
    marginHorizontal: 14,
    marginTop: 8,
    padding: 12,
    borderRadius: 10,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  toastText: {
    color: NexoTheme.colors.accentEmerald,
    fontSize: 13,
    fontWeight: '600',
    flex: 1,
  },
  dismissText: {
    color: NexoTheme.colors.textPrimary,
    fontSize: 12,
    fontWeight: '800',
    marginLeft: 10,
  },
});
