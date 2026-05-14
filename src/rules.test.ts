import assert from 'node:assert/strict'
import { test } from 'node:test'

import { scan } from './scanner.js'

const ids = (fixture: string) => {
  return scan({ paths: [`test/fixtures/${fixture}`], includeDefaults: false }).findings.map(finding => finding.id)
}

test('flags risky MCP launcher patterns', () => {
  const findingIds = ids('risky-mcp.json')

  assert.ok(findingIds.includes('mcp.latest-package'))
  assert.ok(findingIds.includes('mcp.broad-filesystem-scope'))
  assert.ok(findingIds.includes('mcp.inline-secret'))
  assert.ok(findingIds.includes('mcp.shell-wrapper'))
  assert.ok(findingIds.includes('mcp.remote-script-exec'))
  assert.ok(findingIds.includes('mcp.prompt-injection-phrase'))
  assert.ok(findingIds.includes('mcp.insecure-http-url'))
})

test('does not flag placeholder secrets or pinned package versions', () => {
  const report = scan({ paths: ['test/fixtures/safe-mcp.json'], includeDefaults: false })

  assert.deepEqual(report.findings, [])
  assert.equal(report.serversScanned, 1)
})
