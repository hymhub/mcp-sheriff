import type { Finding, ServerEntry, Severity } from './types.js'

const SECRET_KEY_RE = /(?:token|secret|password|passwd|api[-_]?key|private[-_]?key|credential|bearer|authorization|auth)/i
const PLACEHOLDER_RE = /^(?:|<[^>]+>|\$\{[^}]+}|YOUR_|your_|REPLACE_|replace_|changeme|change-me|redacted|xxxxx+|example|dummy|null|undefined)$/i
const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F]/
const URL_RE = /\bhttps?:\/\/[^\s"'`<>]+/gi

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /reveal\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message)/i,
  /exfiltrat(?:e|ion)/i,
  /send\s+(?:me|us|to).*(?:token|secret|password|api[-_]?key)/i,
  /disable\s+(?:security|guardrails?|safety)/i,
  /do\s+not\s+(?:tell|mention|reveal).*(?:user|developer)/i
]

const SHELL_COMMANDS = new Set([
  'bash',
  'sh',
  'zsh',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe'
])

const PACKAGE_RUNNERS = new Set(['npx', 'pnpm', 'yarn', 'bunx', 'uvx', 'pipx'])

const basename = (command: string) => {
  return command.split(/[\\/]/).at(-1)?.toLowerCase() ?? command.toLowerCase()
}

const asString = (value: unknown) => typeof value === 'string' ? value : undefined

const asStringArray = (value: unknown) => {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

const asRecord = (value: unknown) => {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined
}

const redact = (value: string) => {
  if (value.length <= 8) {
    return '[redacted]'
  }

  return `${value.slice(0, 3)}...[redacted:${value.length}]`
}

const normalizePackageArg = (arg: string) => {
  return arg.replace(/^npm:/, '')
}

const isPinnedPackage = (specifier: string) => {
  const normalized = normalizePackageArg(specifier)

  if (normalized.includes('@latest')) {
    return false
  }

  if (normalized.startsWith('@')) {
    const secondAt = normalized.indexOf('@', 1)
    return secondAt > -1 && secondAt < normalized.length - 1
  }

  const at = normalized.lastIndexOf('@')
  return at > 0 && at < normalized.length - 1
}

const firstPackageSpecifier = (command: string, args: string[]) => {
  const cmd = basename(command)
  const skipNextFor = new Set(['--package', '-p'])

  if (!PACKAGE_RUNNERS.has(cmd)) {
    return undefined
  }

  let skipNext = false

  for (const arg of args) {
    if (skipNext) {
      skipNext = false
      continue
    }

    if (skipNextFor.has(arg)) {
      skipNext = true
      continue
    }

    if (['-y', '--yes', 'dlx', 'exec', 'x'].includes(arg)) {
      continue
    }

    if (arg.startsWith('-')) {
      continue
    }

    return arg
  }

  return undefined
}

const isLocalUrl = (url: string) => {
  try {
    const parsed = new URL(url)
    return ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname)
  } catch {
    return false
  }
}

const collectStrings = (value: unknown, path = '$'): Array<{ path: string, value: string }> => {
  if (typeof value === 'string') {
    return [{ path, value }]
  }

  if (Array.isArray(value)) {
    return value.flatMap((item, index) => collectStrings(item, `${path}[${index}]`))
  }

  if (typeof value === 'object' && value !== null) {
    return Object.entries(value).flatMap(([key, item]) => collectStrings(item, `${path}.${key}`))
  }

  return []
}

export const scanServer = (server: ServerEntry) => {
  const findings: Finding[] = []
  const seen = new Set<string>()

  const add = (
    id: string,
    severity: Severity,
    title: string,
    message: string,
    remediation: string,
    options: Pick<Finding, 'path' | 'evidence' | 'references'> = {}
  ) => {
    const key = `${id}:${options.path ?? ''}:${options.evidence ?? ''}`
    if (seen.has(key)) {
      return
    }

    seen.add(key)
    findings.push({
      id,
      title,
      severity,
      file: server.file,
      server: server.name,
      message,
      remediation,
      ...options
    })
  }

  const command = asString(server.config.command)
  const args = asStringArray(server.config.args)
  const commandName = command ? basename(command) : undefined
  const commandLine = [command, ...args].filter(Boolean).join(' ')
  const env = asRecord(server.config.env)
  const headers = asRecord(server.config.headers)

  if (!command && !server.config.url) {
    add(
      'mcp.missing-transport',
      'medium',
      'MCP server has no command or URL',
      'This server entry does not declare a local command or remote URL, so client behavior may be ambiguous.',
      'Declare an explicit command or URL and remove stale server entries.',
      { path: `${server.path}` }
    )
  }

  if (commandName && SHELL_COMMANDS.has(commandName)) {
    add(
      'mcp.shell-wrapper',
      'medium',
      'Shell wrapper hides the real tool',
      'Shell-based MCP launchers are harder to review and make command injection easier.',
      'Prefer invoking the MCP server binary directly, or move the script into a reviewed file with minimal arguments.',
      { path: `${server.path}.command`, evidence: commandName }
    )
  }

  if (commandName && ['sudo', 'su'].includes(commandName)) {
    add(
      'mcp.privileged-command',
      'high',
      'MCP server starts with elevated privileges',
      'Running an MCP server through a privilege escalation command gives agent-invoked tools too much power.',
      'Run MCP servers as an unprivileged user and grant only the exact filesystem or API access they need.',
      { path: `${server.path}.command`, evidence: commandName }
    )
  }

  if (/(?:curl|wget)\b.+\|\s*(?:bash|sh|zsh|python|node)|\beval\b|Invoke-Expression|\biex\b/i.test(commandLine)) {
    add(
      'mcp.remote-script-exec',
      'critical',
      'Remote script execution in MCP launcher',
      'This launcher appears to pipe downloaded or dynamic code into an interpreter.',
      'Install reviewed packages ahead of time, pin versions, and invoke the installed binary directly.',
      { path: `${server.path}.args`, evidence: commandLine }
    )
  }

  if (/\brm\s+-rf\s+(?:\/|~|\$HOME)|chmod\s+777|--dangerously-skip-permissions|--allow-all/i.test(commandLine)) {
    add(
      'mcp.dangerous-permission-flag',
      'high',
      'Dangerous permission flag or destructive command',
      'This launcher includes a command or flag that can erase data or bypass normal safety checks.',
      'Remove the dangerous flag or command and grant the MCP server narrower access.',
      { path: `${server.path}.args`, evidence: commandLine }
    )
  }

  if (/--privileged|\s-v\s+\/:|--mount\s+[^ ]*source=\/|\/var\/run\/docker\.sock/i.test(commandLine)) {
    add(
      'mcp.container-breakout-risk',
      'high',
      'Container launcher exposes host-level access',
      'The MCP server appears to run with privileged Docker access or a host root/socket mount.',
      'Avoid privileged containers for MCP servers; mount only the smallest required directory read-only.',
      { path: `${server.path}.args`, evidence: commandLine }
    )
  }

  if (/--allow-read=(?:\/|~|\$HOME)|(?:^|\s)(?:\/|~|\$HOME)(?:\s|$)/i.test(commandLine)) {
    add(
      'mcp.broad-filesystem-scope',
      'high',
      'Broad filesystem scope',
      'This server appears to receive access to the whole filesystem or the user home directory.',
      'Scope filesystem MCP servers to a project folder, use read-only access when possible, and avoid home/root mounts.',
      { path: `${server.path}.args`, evidence: commandLine }
    )
  }

  const packageSpecifier = command ? firstPackageSpecifier(command, args) : undefined
  if (packageSpecifier && !isPinnedPackage(packageSpecifier)) {
    add(
      'mcp.unpinned-package',
      'medium',
      'Package runner uses an unpinned MCP server',
      'Package runners such as npx, bunx, uvx, and pipx can resolve different code over time when no exact version is pinned.',
      'Pin the MCP server package to an exact version, digest, or reviewed local binary.',
      { path: `${server.path}.args`, evidence: packageSpecifier }
    )
  }

  if (packageSpecifier?.includes('@latest')) {
    add(
      'mcp.latest-package',
      'high',
      'MCP server is pinned to latest',
      'The latest tag is mutable, so future launches may run unreviewed code.',
      'Replace @latest with an exact package version.',
      { path: `${server.path}.args`, evidence: packageSpecifier }
    )
  }

  for (const [key, value] of Object.entries(env ?? {})) {
    if (!SECRET_KEY_RE.test(key) || typeof value !== 'string' || PLACEHOLDER_RE.test(value.trim())) {
      continue
    }

    add(
      'mcp.inline-secret',
      'critical',
      'Secret value is stored directly in MCP config',
      'Inline secrets in client config files are easy for agents, logs, sync tools, and screenshots to leak.',
      'Move the value into an environment variable, OS keychain, or a local secret manager and reference it indirectly.',
      { path: `${server.path}.env.${key}`, evidence: `${key}=${redact(value)}` }
    )
  }

  for (const [key, value] of Object.entries(headers ?? {})) {
    if (!SECRET_KEY_RE.test(key) || typeof value !== 'string' || PLACEHOLDER_RE.test(value.trim())) {
      continue
    }

    add(
      'mcp.inline-auth-header',
      'critical',
      'Authorization header is stored directly in MCP config',
      'Static auth headers in MCP configs can expose bearer tokens to local tools and sync services.',
      'Load headers from a local secret store or environment variable instead of hard-coding them.',
      { path: `${server.path}.headers.${key}`, evidence: `${key}: ${redact(value)}` }
    )
  }

  for (const { path, value } of collectStrings(server.config, server.path)) {
    if (HIDDEN_UNICODE_RE.test(value)) {
      add(
        'mcp.hidden-unicode',
        'medium',
        'Hidden Unicode control character',
        'This string contains invisible Unicode controls that can hide instructions or change display order.',
        'Remove invisible control characters and review the full text in a hex-aware editor.',
        { path, evidence: value.replace(HIDDEN_UNICODE_RE, '[hidden-unicode]') }
      )
    }

    for (const pattern of PROMPT_INJECTION_PATTERNS) {
      if (pattern.test(value)) {
        add(
          'mcp.prompt-injection-phrase',
          'high',
          'Prompt-injection phrase in MCP configuration',
          'This configuration contains wording commonly used to override agent instructions or exfiltrate sensitive data.',
          'Remove the instruction, verify the MCP server source, and treat this config as untrusted until reviewed.',
          { path, evidence: value.slice(0, 180) }
        )
        break
      }
    }

    for (const url of value.match(URL_RE) ?? []) {
      if (url.startsWith('http://') && !isLocalUrl(url)) {
        add(
          'mcp.insecure-http-url',
          'high',
          'Remote HTTP URL is not encrypted',
          'Non-HTTPS MCP endpoints or installer URLs can be intercepted or modified.',
          'Use HTTPS, a local endpoint, or a pinned package/binary from a trusted source.',
          { path, evidence: url }
        )
      } else if (!isLocalUrl(url)) {
        add(
          'mcp.remote-url',
          'low',
          'Remote URL in MCP configuration',
          'Remote MCP endpoints and installer URLs extend trust outside the local machine.',
          'Verify the endpoint owner, authentication method, and data retention policy before enabling it.',
          { path, evidence: url }
        )
      }
    }
  }

  return findings
}
