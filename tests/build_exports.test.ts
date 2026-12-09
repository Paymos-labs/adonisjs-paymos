import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, expect, it } from 'vitest'

function listFilesRecursive(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full))
    } else {
      out.push(full)
    }
  }
  return out
}

describe('Compiled build/ exports & packaged stubs verification', () => {
  it('verifies every package.json export resolves cleanly, stubs exist in build/stubs, and zero .map files are emitted', async () => {
    const pkgRoot = resolve(process.cwd())
    const buildDir = join(pkgRoot, 'build')
    expect(existsSync(buildDir)).toBe(true)

    const buildFiles = listFilesRecursive(buildDir)
    const mapFiles = buildFiles.filter((file) => file.endsWith('.map'))
    expect(mapFiles).toEqual([])

    const pkg = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')) as {
      exports: Record<string, string | { types: string; import: string }>
    }

    for (const [subpath, target] of Object.entries(pkg.exports)) {
      if (typeof target === 'string') {
        expect(existsSync(join(pkgRoot, target)), `Missing ${subpath} -> ${target}`).toBe(true)
        continue
      }
      expect(existsSync(join(pkgRoot, target.import)), `Missing import ${target.import}`).toBe(true)
      expect(existsSync(join(pkgRoot, target.types)), `Missing types ${target.types}`).toBe(true)
    }

    const rootMod = (await import(pathToFileURL(join(buildDir, 'index.js')).href)) as Record<
      string,
      unknown
    >
    const providerMod = (await import(
      pathToFileURL(join(buildDir, 'providers', 'paymos_provider.js')).href
    )) as { default: unknown; PaymosProvider: unknown }
    const middlewareMod = (await import(
      pathToFileURL(
        join(buildDir, 'src', 'middleware', 'paymos_webhook_middleware.js'),
      ).href
    )) as { default: { prototype: { handle: { length: number } } } }
    const webhooksMod = (await import(
      pathToFileURL(join(buildDir, 'src', 'webhooks.js')).href
    )) as Record<string, unknown>
    const configureMod = (await import(
      pathToFileURL(join(buildDir, 'configure.js')).href
    )) as { configure: unknown }
    const stubsMod = (await import(
      pathToFileURL(join(buildDir, 'stubs', 'main.js')).href
    )) as { stubsRoot: string }

    expect(typeof rootMod.defineConfig).toBe('function')
    expect(typeof rootMod.PaymosClient).toBe('function')
    expect(typeof rootMod.configure).toBe('function')
    expect(rootMod.PAYMOS_PROBLEM_CONTENT_TYPE).toBe('application/problem+json; charset=utf-8')
    expect(rootMod.PAYMOS_PROBLEM_TYPE_BASE).toBe('https://paymos.io/docs/errors/codes')
    expect(typeof providerMod.default).toBe('function')
    expect(providerMod.default).toBe(providerMod.PaymosProvider)
    expect(typeof middlewareMod.default).toBe('function')
    expect(middlewareMod.default.prototype.handle.length).toBe(2)
    expect(typeof webhooksMod.verifyWebhookSignature).toBe('function')
    expect(typeof configureMod.configure).toBe('function')

    const builtStubPath = join(stubsMod.stubsRoot, 'config', 'paymos.stub')
    expect(existsSync(builtStubPath)).toBe(true)
    expect(readFileSync(builtStubPath, 'utf8')).toContain('defineConfig')
  })
})
