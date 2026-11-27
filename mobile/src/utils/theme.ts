/**
 * NEXO Visual Identity & Dark Obsidian Theme (Section 6)
 *
 * Palette:
 * - Deep Obsidian Black (#06080C)
 * - Graphite Surface (#0F141C)
 * - Elevated Slate (#171E29)
 * - Emerald Privacy Accent (#10B981)
 * - Cyan Crypto Accent (#06B6D4)
 */

export const NexoTheme = {
  colors: {
    background: '#06080C',
    surface: '#0F141C',
    surfaceElevated: '#171E29',
    surfaceHighlight: '#1F2937',
    border: '#242F3F',
    textPrimary: '#F3F6FA',
    textSecondary: '#94A3B8',
    textMuted: '#64748B',
    accentEmerald: '#10B981',
    accentEmeraldDim: 'rgba(16, 185, 129, 0.14)',
    accentCyan: '#06B6D4',
    accentCyanDim: 'rgba(6, 182, 212, 0.14)',
    warningAmber: '#F59E0B',
    dangerCrimson: '#EF4444',
    dangerDim: 'rgba(239, 68, 68, 0.15)',
    bubbleOutgoing: '#112A26',
    bubbleIncoming: '#131A24',
  },
  spacing: {
    xs: 4,
    sm: 8,
    md: 14,
    lg: 20,
    xl: 28,
  },
  radius: {
    sm: 8,
    md: 14,
    lg: 20,
    pill: 999,
  },
};

export const COUNTRY_DIAL_CODES = [
  { code: 'BR', name: 'Brasil', dial: '+55' },
  { code: 'PT', name: 'Portugal', dial: '+351' },
  { code: 'US', name: 'Estados Unidos', dial: '+1' },
  { code: 'CH', name: 'Suíça', dial: '+41' },
  { code: 'DE', name: 'Alemanha', dial: '+49' },
  { code: 'GB', name: 'Reino Unido', dial: '+44' },
  { code: 'IS', name: 'Islândia', dial: '+354' },
];

export const EPHEMERAL_OPTIONS = [
  { label: 'Desativado', seconds: 0 },
  { label: '30 segundos', seconds: 30 },
  { label: '1 minuto', seconds: 60 },
  { label: '5 minutos', seconds: 300 },
  { label: '15 minutos', seconds: 900 },
  { label: '1 hora', seconds: 3600 },
  { label: '6 horas', seconds: 21600 },
  { label: '12 horas', seconds: 43200 },
  { label: '24 horas', seconds: 86400 },
  { label: '7 dias', seconds: 604800 },
];
