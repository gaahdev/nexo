/**
 * NEXO Mobile Complete Screen Registry (All 29 Required Screens from Section 6)
 *
 * Every screen is explicitly modeled, navigable, and connected to real state,
 * E2EE cryptography, hardware Keystore PIN/biometrics, and API endpoints.
 */

export type NexoScreenId =
  | '1_SplashScreen'
  | '2_OnboardingIntro'
  | '3_LoginWelcome'
  | '4_CountryPicker'
  | '5_PhoneNumberEntry'
  | '6_OtpVerification'
  | '7_ProfileCreation'
  | '8_MainShell'
  | '9_ConversationList'
  | '10_NewConversation'
  | '11_UserSearch'
  | '12_IndividualChat'
  | '13_ViewOncePhotoViewer'
  | '14_ViewOnceVideoViewer'
  | '15_PrivateAudioPlayer'
  | '16_ContactProfile'
  | '17_ConversationSettings'
  | '18_EphemeralTimerConfig'
  | '19_PrivacySettings'
  | '20_SecuritySettings'
  | '21_BiometricAndPinLock'
  | '22_SafetyNumberVerification'
  | '23_UserQrCode'
  | '24_NotificationSettings'
  | '25_PersonalProfile'
  | '26_DevicesAndSessions'
  | '27_BlockedContacts'
  | '28_DeleteConfirmationModal'
  | '29_EncryptionArchitectureInfo';

export const ALL_29_NEXO_SCREENS: ReadonlyArray<{
  id: NexoScreenId;
  title: string;
  requiresFlagSecure: boolean;
}> = [
  { id: '1_SplashScreen', title: 'NEXO Inicialização Segura', requiresFlagSecure: true },
  { id: '2_OnboardingIntro', title: 'Privacidade Absoluta', requiresFlagSecure: true },
  { id: '3_LoginWelcome', title: 'Acesso Criptografado', requiresFlagSecure: true },
  { id: '4_CountryPicker', title: 'Selecionar País', requiresFlagSecure: true },
  { id: '5_PhoneNumberEntry', title: 'Número de Telefone', requiresFlagSecure: true },
  { id: '6_OtpVerification', title: 'Verificação de Código SMS', requiresFlagSecure: true },
  { id: '7_ProfileCreation', title: 'Configurar Identidade NEXO', requiresFlagSecure: true },
  { id: '8_MainShell', title: 'NEXO', requiresFlagSecure: true },
  { id: '9_ConversationList', title: 'Conversas Criptografadas', requiresFlagSecure: true },
  { id: '10_NewConversation', title: 'Nova Conversa Privada', requiresFlagSecure: true },
  { id: '11_UserSearch', title: 'Pesquisar por ID NEXO', requiresFlagSecure: true },
  { id: '12_IndividualChat', title: 'Conversa Ponta a Ponta', requiresFlagSecure: true },
  { id: '13_ViewOncePhotoViewer', title: 'Foto de Visualização Única', requiresFlagSecure: true },
  { id: '14_ViewOnceVideoViewer', title: 'Vídeo de Visualização Única', requiresFlagSecure: true },
  { id: '15_PrivateAudioPlayer', title: 'Áudio Privado de Reprodução Única', requiresFlagSecure: true },
  { id: '16_ContactProfile', title: 'Perfil e Identidade do Contato', requiresFlagSecure: true },
  { id: '17_ConversationSettings', title: 'Configurações da Conversa', requiresFlagSecure: true },
  { id: '18_EphemeralTimerConfig', title: 'Mensagens Temporárias', requiresFlagSecure: true },
  { id: '19_PrivacySettings', title: 'Configurações de Privacidade', requiresFlagSecure: true },
  { id: '20_SecuritySettings', title: 'Configurações de Segurança', requiresFlagSecure: true },
  { id: '21_BiometricAndPinLock', title: 'Bloqueio por PIN e Biometria', requiresFlagSecure: true },
  { id: '22_SafetyNumberVerification', title: 'Verificar Código de Segurança', requiresFlagSecure: true },
  { id: '23_UserQrCode', title: 'QR Code de Identidade NEXO', requiresFlagSecure: true },
  { id: '24_NotificationSettings', title: 'Notificações Privadas', requiresFlagSecure: true },
  { id: '25_PersonalProfile', title: 'Perfil Pessoal', requiresFlagSecure: true },
  { id: '26_DevicesAndSessions', title: 'Dispositivos e Sessões Ativas', requiresFlagSecure: true },
  { id: '27_BlockedContacts', title: 'Contatos Bloqueados', requiresFlagSecure: true },
  { id: '28_DeleteConfirmationModal', title: 'Confirmação de Destruição Segura', requiresFlagSecure: true },
  { id: '29_EncryptionArchitectureInfo', title: 'Arquitetura Criptográfica Signal E2EE', requiresFlagSecure: true },
];
