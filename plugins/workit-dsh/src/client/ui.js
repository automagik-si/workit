import React from 'react'
import { validateHttpsUrl } from './safe-url.js'
import { openWorkitPreview } from './workspace-path.js'

export const h = React.createElement

const TONE_STYLES = {
  neutral: {
    background: 'var(--bg-tertiary, rgba(127, 127, 127, 0.14))',
    color: 'var(--text-secondary, #4b5563)',
    borderColor: 'var(--border-subtle, rgba(127, 127, 127, 0.22))',
  },
  info: {
    background: 'rgba(0, 112, 135, 0.12)',
    color: 'var(--accent-primary, #007087)',
    borderColor: 'rgba(0, 112, 135, 0.28)',
  },
  success: {
    background: 'rgba(22, 163, 74, 0.12)',
    color: '#15803d',
    borderColor: 'rgba(22, 163, 74, 0.28)',
  },
  warning: {
    background: 'rgba(217, 119, 6, 0.14)',
    color: '#b45309',
    borderColor: 'rgba(217, 119, 6, 0.3)',
  },
  danger: {
    background: 'rgba(220, 38, 38, 0.12)',
    color: '#b91c1c',
    borderColor: 'rgba(220, 38, 38, 0.28)',
  },
}

export const styles = {
  card: {
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
    padding: '10px 12px',
    borderRadius: '10px',
    border: '1px solid var(--border-subtle, rgba(127, 127, 127, 0.22))',
    background: 'var(--bg-secondary, rgba(127, 127, 127, 0.05))',
    color: 'var(--text-primary, inherit)',
    fontSize: '12.5px',
    lineHeight: 1.45,
  },
  header: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '8px',
    flexWrap: 'wrap',
  },
  titleGroup: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
    minWidth: 0,
    flexWrap: 'wrap',
  },
  title: {
    fontWeight: 600,
    fontSize: '13px',
    overflowWrap: 'anywhere',
  },
  muted: {
    color: 'var(--text-secondary, rgba(127, 127, 127, 0.85))',
    fontSize: '11.5px',
    overflowWrap: 'anywhere',
  },
  badge: {
    display: 'inline-flex',
    alignItems: 'center',
    padding: '1px 7px',
    borderRadius: '999px',
    border: '1px solid transparent',
    fontSize: '11px',
    fontWeight: 600,
    lineHeight: 1.5,
    whiteSpace: 'nowrap',
  },
  rowList: {
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  },
  row: {
    display: 'flex',
    flexDirection: 'column',
    gap: '2px',
    padding: '6px 8px',
    borderRadius: '7px',
    background: 'var(--bg-primary, rgba(255, 255, 255, 0.04))',
    border: '1px solid var(--border-subtle, rgba(127, 127, 127, 0.16))',
  },
  rowTop: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '8px',
    flexWrap: 'wrap',
  },
  actionsRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
    flexWrap: 'wrap',
    marginTop: '2px',
  },
  button: {
    appearance: 'none',
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '5px',
    padding: '4px 10px',
    borderRadius: '7px',
    border: '1px solid var(--border-subtle, rgba(127, 127, 127, 0.3))',
    background: 'var(--bg-primary, transparent)',
    color: 'var(--text-primary, inherit)',
    fontSize: '12px',
    fontWeight: 600,
    cursor: 'pointer',
    textDecoration: 'none',
  },
  buttonPrimary: {
    background: 'var(--accent-primary, #007087)',
    borderColor: 'var(--accent-primary, #007087)',
    color: '#ffffff',
  },
  buttonDanger: {
    background: 'rgba(220, 38, 38, 0.12)',
    borderColor: 'rgba(220, 38, 38, 0.32)',
    color: '#b91c1c',
  },
  code: {
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    fontSize: '11.5px',
    padding: '1px 4px',
    borderRadius: '4px',
    background: 'var(--bg-tertiary, rgba(127, 127, 127, 0.12))',
    overflowWrap: 'anywhere',
  },
  delText: {
    textDecoration: 'line-through',
    background: 'rgba(220, 38, 38, 0.14)',
    color: '#b91c1c',
    padding: '1px 4px',
    borderRadius: '4px',
    overflowWrap: 'anywhere',
  },
  insText: {
    background: 'rgba(22, 163, 74, 0.14)',
    color: '#15803d',
    padding: '1px 4px',
    borderRadius: '4px',
    overflowWrap: 'anywhere',
  },
}

export function Badge({ label, tone = 'neutral' }) {
  if (!label) {
    return null
  }
  const palette = TONE_STYLES[tone] || TONE_STYLES.neutral
  return h(
    'span',
    {
      style: { ...styles.badge, ...palette },
      'data-workit-badge': tone,
    },
    label,
  )
}

export function Card({ testId, title, badge, badgeTone = 'neutral', subtitle, children }) {
  return h(
    'div',
    {
      style: styles.card,
      'data-workit-card': testId || 'workit',
    },
    h(
      'div',
      { style: styles.header },
      h(
        'div',
        { style: styles.titleGroup },
        h('span', { style: styles.title }, title),
        badge ? h(Badge, { label: badge, tone: badgeTone }) : null,
      ),
      subtitle ? h('span', { style: styles.muted }, subtitle) : null,
    ),
    children,
  )
}

export function ActionButton({ label, onClick, primary = false, danger = false, disabled = false, testId }) {
  const extra = primary
    ? styles.buttonPrimary
    : danger
      ? styles.buttonDanger
      : null
  return h(
    'button',
    {
      type: 'button',
      onClick,
      disabled,
      'data-workit-action': testId || undefined,
      style: {
        ...styles.button,
        ...(extra || {}),
        ...(disabled ? { opacity: 0.6, cursor: 'default' } : {}),
      },
    },
    label,
  )
}

export function SafeExternalLink({ href, label, allowedHosts = null, primary = false, testId }) {
  const safeHref = validateHttpsUrl(href, allowedHosts)
  if (!safeHref) {
    return null
  }
  return h(
    'a',
    {
      href: safeHref,
      target: '_blank',
      rel: 'noopener noreferrer',
      'data-workit-link': testId || undefined,
      style: {
        ...styles.button,
        ...(primary ? styles.buttonPrimary : {}),
      },
    },
    label,
  )
}

export function PreviewButton({ omni, sessionId, relPath, label = 'Open Live Preview' }) {
  if (!relPath) {
    return null
  }
  return h(ActionButton, {
    label,
    primary: true,
    testId: 'open-live-preview',
    onClick: () => {
      openWorkitPreview(omni, sessionId, relPath)
    },
  })
}

export function ErrorBanner({ message }) {
  if (!message) {
    return null
  }
  return h(
    'div',
    {
      role: 'alert',
      style: {
        ...styles.row,
        ...TONE_STYLES.danger,
      },
    },
    message,
  )
}

export function WarningBanner({ message }) {
  if (!message) {
    return null
  }
  return h(
    'div',
    {
      role: 'status',
      style: {
        ...styles.row,
        ...TONE_STYLES.warning,
      },
    },
    message,
  )
}
