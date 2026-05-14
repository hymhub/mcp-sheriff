import { extractServers, loadJsonFiles, resolveInputPaths } from './discover.js'
import { scanServer } from './rules.js'
import { emptySummary } from './severity.js'
import type { Finding, ScanOptions, ScanReport } from './types.js'

export const VERSION = '0.1.2'

export const scan = (options: ScanOptions = {}): ScanReport => {
  const paths = resolveInputPaths(options.paths ?? [], options.includeDefaults ?? true)
  const files = loadJsonFiles(paths)
  const servers = files.flatMap(file => extractServers(file))
  const findings: Finding[] = servers.flatMap(server => scanServer(server))
  const summary = emptySummary()

  for (const finding of findings) {
    summary[finding.severity] += 1
  }

  return {
    tool: {
      name: 'mcp-sheriff',
      version: VERSION
    },
    scannedAt: new Date().toISOString(),
    filesScanned: files.map(file => file.path),
    serversScanned: servers.length,
    findings,
    summary
  }
}
