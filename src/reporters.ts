import { relativeFileHint } from './discover.js'
import { isAtLeast } from './severity.js'
import type { Finding, ScanReport, Severity } from './types.js'

const severityLabel = (severity: Severity) => severity.toUpperCase().padEnd(8, ' ')

export const formatText = (report: ScanReport) => {
  const lines = [
    'MCP Sheriff security preflight',
    '',
    `Files scanned: ${report.filesScanned.length}`,
    `MCP servers:    ${report.serversScanned}`,
    `Findings:       ${report.findings.length} (${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low, ${report.summary.info} info)`
  ]

  if (report.filesScanned.length > 0) {
    lines.push('', 'Scanned files:')
    for (const file of report.filesScanned) {
      lines.push(`  - ${relativeFileHint(file)}`)
    }
  }

  if (report.findings.length === 0) {
    lines.push('', 'No risky MCP configuration patterns found.')
    return `${lines.join('\n')}\n`
  }

  lines.push('', 'Findings:')

  for (const finding of report.findings) {
    lines.push(
      '',
      `[${severityLabel(finding.severity)}] ${finding.id}: ${finding.title}`,
      `  File: ${relativeFileHint(finding.file)}${finding.server ? ` (${finding.server})` : ''}`
    )

    if (finding.path) {
      lines.push(`  Path: ${finding.path}`)
    }

    if (finding.evidence) {
      lines.push(`  Evidence: ${finding.evidence}`)
    }

    lines.push(
      `  Why: ${finding.message}`,
      `  Fix: ${finding.remediation}`
    )
  }

  return `${lines.join('\n')}\n`
}

export const formatJson = (report: ScanReport) => `${JSON.stringify(report, null, 2)}\n`

const levelFor = (severity: Severity) => {
  if (['critical', 'high'].includes(severity)) {
    return 'error'
  }

  if (severity === 'medium') {
    return 'warning'
  }

  return 'note'
}

export const formatSarif = (report: ScanReport) => {
  const rules = new Map<string, Finding>()

  for (const finding of report.findings) {
    rules.set(finding.id, finding)
  }

  return `${JSON.stringify({
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            semanticVersion: report.tool.version,
            rules: [...rules.values()].map(finding => ({
              id: finding.id,
              name: finding.title,
              shortDescription: { text: finding.title },
              fullDescription: { text: finding.message },
              help: { text: finding.remediation },
              properties: {
                severity: finding.severity
              }
            }))
          }
        },
        results: report.findings.map(finding => ({
          ruleId: finding.id,
          level: levelFor(finding.severity),
          message: { text: `${finding.title}: ${finding.message}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: relativeFileHint(finding.file)
                },
                region: {
                  startLine: 1
                }
              },
              logicalLocations: finding.path ? [{ name: finding.path }] : undefined
            }
          ],
          properties: {
            server: finding.server,
            evidence: finding.evidence,
            remediation: finding.remediation
          }
        }))
      }
    ]
  }, null, 2)}\n`
}

export const shouldFail = (report: ScanReport, threshold: Severity | 'none') => {
  return threshold !== 'none' && report.findings.some(finding => isAtLeast(finding.severity, threshold))
}
