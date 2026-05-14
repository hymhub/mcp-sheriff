import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

import type { ServerEntry, SourceFile } from './types.js'

const CONFIG_FILE_NAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'claude_desktop_config.json'
])

const DEFAULT_IGNORES = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo'
])

export const defaultConfigPaths = (cwd = process.cwd()) => {
  const home = homedir()
  const paths = [
    join(cwd, 'mcp.json'),
    join(cwd, '.mcp.json'),
    join(cwd, '.cursor', 'mcp.json'),
    join(cwd, '.vscode', 'mcp.json'),
    join(home, '.cursor', 'mcp.json'),
    join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    join(home, '.config', 'Claude', 'claude_desktop_config.json')
  ]

  if (process.env.APPDATA) {
    paths.push(join(process.env.APPDATA, 'Claude', 'claude_desktop_config.json'))
    paths.push(join(process.env.APPDATA, 'Cursor', 'mcp.json'))
  }

  return [...new Set(paths.map(path => resolve(path)))]
}

const shouldScanFile = (path: string) => {
  const name = path.split(/[\\/]/).at(-1) ?? ''

  return CONFIG_FILE_NAMES.has(name) || path.endsWith('.json')
}

const walkDirectory = (root: string, maxDepth = 6) => {
  const files: string[] = []

  const visit = (current: string, depth: number) => {
    if (depth > maxDepth) {
      return
    }

    for (const entry of readdirSync(current, { withFileTypes: true })) {
      if (DEFAULT_IGNORES.has(entry.name)) {
        continue
      }

      const path = join(current, entry.name)

      if (entry.isDirectory()) {
        visit(path, depth + 1)
      } else if (entry.isFile() && shouldScanFile(path)) {
        files.push(path)
      }
    }
  }

  visit(root, 0)

  return files
}

export const resolveInputPaths = (paths: string[], includeDefaults = true) => {
  const resolved = new Set<string>()

  if (includeDefaults && paths.length === 0) {
    for (const path of defaultConfigPaths()) {
      if (existsSync(path)) {
        resolved.add(path)
      }
    }
  }

  for (const input of paths) {
    const path = resolve(input)
    if (!existsSync(path)) {
      continue
    }

    const stats = statSync(path)

    if (stats.isDirectory()) {
      for (const file of walkDirectory(path)) {
        resolved.add(resolve(file))
      }
    } else if (stats.isFile() && shouldScanFile(path)) {
      resolved.add(path)
    }
  }

  return [...resolved]
}

export const loadJsonFiles = (paths: string[]): SourceFile[] => {
  const files: SourceFile[] = []

  for (const path of paths) {
    const contents = readFileSync(path, 'utf8')
    files.push({
      path,
      json: JSON.parse(contents)
    })
  }

  return files
}

const isRecord = (value: unknown): value is Record<string, unknown> => {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

const objectEntries = (value: unknown) => {
  return isRecord(value) ? Object.entries(value) : []
}

export const extractServers = (file: SourceFile): ServerEntry[] => {
  const roots: Array<[string, unknown]> = []

  if (isRecord(file.json)) {
    roots.push(['mcpServers', file.json.mcpServers])
    roots.push(['servers', file.json.servers])

    if (isRecord(file.json.mcp)) {
      roots.push(['mcp.servers', file.json.mcp.servers])
    }
  }

  const servers: ServerEntry[] = []

  for (const [rootPath, root] of roots) {
    for (const [name, config] of objectEntries(root)) {
      if (isRecord(config)) {
        servers.push({
          name,
          file: file.path,
          path: `${rootPath}.${name}`,
          config
        })
      }
    }
  }

  return servers
}

export const relativeFileHint = (file: string) => {
  const cwd = process.cwd()
  const resolved = resolve(file)

  return resolved.startsWith(cwd) ? resolved.slice(cwd.length + 1) : resolved
}

export const parentHint = (file: string) => dirname(file)
