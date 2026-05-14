import type { Severity } from './types.js'

export const severityOrder: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
}

export const emptySummary = () => ({
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0
})

export const isAtLeast = (actual: Severity, threshold: Severity) => {
  return severityOrder[actual] >= severityOrder[threshold]
}
