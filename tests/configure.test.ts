import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type Configure from '@adonisjs/core/commands/configure'
import { describe, expect, it, vi } from 'vitest'
import { configure as configureFromSubpath } from '../configure.js'
import { configure, stubsRoot } from '../index.js'

describe('AdonisJS configure command & config stub', () => {
  it('scaffolds config/paymos.ts, registers provider, and defines env vars & validations', async () => {
    expect(configure).toBe(configureFromSubpath)

    const stubFile = join(stubsRoot, 'config', 'paymos.stub')
    expect(existsSync(stubFile)).toBe(true)

    const stubContent = readFileSync(stubFile, 'utf8')
    expect(stubContent).toContain("app.configPath('paymos.ts')")
    expect(stubContent).toContain('defineConfig')
    expect(stubContent).toContain("env.get('PAYMOS_API_KEY')")
    expect(stubContent).toContain("env.get('PAYMOS_API_SECRET')")
    expect(stubContent).toContain("env.get('PAYMOS_WEBHOOK_SECRET')")
    expect(stubContent).toContain("env.get('PAYMOS_BASE_URL', 'https://api.paymos.io')")

    const addedProviders: string[] = []
    const codemods = {
      makeUsingStub: vi.fn().mockResolvedValue({ status: 'created' }),
      updateRcFile: vi.fn().mockImplementation(async (cb: (rc: { addProvider(p: string): void }) => void) => {
        cb({
          addProvider(provider: string) {
            addedProviders.push(provider)
          },
        })
      }),
      defineEnvVariables: vi.fn().mockResolvedValue(undefined),
      defineEnvValidations: vi.fn().mockResolvedValue(undefined),
    }

    const command = {
      createCodemods: vi.fn().mockResolvedValue(codemods),
    } as unknown as Configure

    await configure(command)

    expect(codemods.makeUsingStub).toHaveBeenCalledWith(stubsRoot, 'config/paymos.stub', {})
    expect(addedProviders).toEqual(['@paymos/adonisjs/paymos_provider'])
    expect(codemods.defineEnvVariables).toHaveBeenCalledWith(
      {
        PAYMOS_API_KEY: '',
        PAYMOS_API_SECRET: '',
        PAYMOS_PAYOUT_API_KEY: '',
        PAYMOS_PAYOUT_API_SECRET: '',
        PAYMOS_WEBHOOK_SECRET: '',
        PAYMOS_BASE_URL: 'https://api.paymos.io',
      },
      {
        omitFromExample: ['PAYMOS_API_SECRET', 'PAYMOS_PAYOUT_API_SECRET', 'PAYMOS_WEBHOOK_SECRET'],
      },
    )
    expect(codemods.defineEnvValidations).toHaveBeenCalledWith({
      leadingComment: 'Variables for configuring @paymos/adonisjs',
      variables: {
        PAYMOS_API_KEY: 'Env.schema.string()',
        PAYMOS_API_SECRET: 'Env.schema.string()',
        PAYMOS_PAYOUT_API_KEY: 'Env.schema.string.optional()',
        PAYMOS_PAYOUT_API_SECRET: 'Env.schema.string.optional()',
        PAYMOS_WEBHOOK_SECRET: 'Env.schema.string.optional()',
        PAYMOS_BASE_URL: 'Env.schema.string.optional({ format: "url", tld: false })',
      },
    })
  })
})
