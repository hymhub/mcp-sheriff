export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  id: string
  title: string
  severity: Severity
  file: string
  server?: string
  path?: string
  evidence?: string
  message: string
  remediation: string
  references?: string[]
}

export interface SourceFile {
  path: string
  json: unknown
}

export interface ServerEntry {
  name: string
  file: string
  path: string
  config: Record<string, unknown>
}

export interface ScanOptions {
  paths?: string[]
  includeDefaults?: boolean
}

export interface ScanSummary {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface ScanReport {
  tool: {
    name: string
    version: string
  }
  scannedAt: string
  filesScanned: string[]
  serversScanned: number
  findings: Finding[]
  summary: ScanSummary
}
