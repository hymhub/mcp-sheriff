#!/usr/bin/env node
import { formatJson, formatSarif, formatText, shouldFail } from './reporters.js'
import { scan, VERSION } from './scanner.js'
import type { Severity } from './types.js'

type OutputMode = 'text' | 'json' | 'sarif'

const help = () => `mcp-sheriff ${VERSION}

Local-first security preflight for MCP client configs and AI agent tool setups.

Usage:
  mcp-sheriff scan [paths...] [--json|--sarif] [--fail-on <severity|none>] [--no-defaults]

Examples:
  mcp-sheriff scan
  mcp-sheriff scan .cursor/mcp.json --fail-on medium
  mcp-sheriff scan ~/Library/Application\\ Support/Claude/claude_desktop_config.json --json

Options:
  --json              Print a machine-readable JSON report.
  --sarif             Print a SARIF report for code scanning systems.
  --fail-on <level>   Exit 1 when findings at or above the level exist. Default: high.
                      Levels: critical, high, medium, low, info, none.
  --no-defaults       Only scan paths passed on the command line.
  -h, --help          Show help.
  -v, --version       Show version.
`

const parseSeverity = (value: string): Severity | 'none' => {
  const allowed = new Set(['critical', 'high', 'medium', 'low', 'info', 'none'])

  if (!allowed.has(value)) {
    throw new Error(`Invalid --fail-on value: ${value}`)
  }

  return value as Severity | 'none'
}

const main = () => {
  const args = process.argv.slice(2)

  if (args.includes('-h') || args.includes('--help') || args.length === 0) {
    process.stdout.write(help())
    return
  }

  if (args.includes('-v') || args.includes('--version')) {
    process.stdout.write(`${VERSION}\n`)
    return
  }

  const command = args.shift()
  if (command !== 'scan') {
    throw new Error(`Unknown command: ${command ?? '(missing)'}`)
  }

  let output: OutputMode = 'text'
  let failOn: Severity | 'none' = 'high'
  let includeDefaults = true
  const paths: string[] = []

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]

    if (arg === '--json') {
      output = 'json'
    } else if (arg === '--sarif') {
      output = 'sarif'
    } else if (arg === '--no-defaults') {
      includeDefaults = false
    } else if (arg === '--fail-on') {
      const value = args[index + 1]
      if (!value) {
        throw new Error('--fail-on requires a value')
      }
      failOn = parseSeverity(value)
      index += 1
    } else if (arg.startsWith('--fail-on=')) {
      failOn = parseSeverity(arg.slice('--fail-on='.length))
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`)
    } else {
      paths.push(arg)
    }
  }

  const report = scan({ paths, includeDefaults })

  if (output === 'json') {
    process.stdout.write(formatJson(report))
  } else if (output === 'sarif') {
    process.stdout.write(formatSarif(report))
  } else {
    process.stdout.write(formatText(report))
  }

  if (shouldFail(report, failOn)) {
    process.exitCode = 1
  }
}

try {
  main()
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`mcp-sheriff: ${message}\n`)
  process.exitCode = 2
}
