import type Configure from '@adonisjs/core/commands/configure'
import { stubsRoot } from './stubs/main.js'

/**
 * Configures `@paymos/adonisjs` inside an AdonisJS v6 application via
 * `node ace configure @paymos/adonisjs` (or `node ace add @paymos/adonisjs`).
 */
export async function configure(command: Configure): Promise<void> {
  const codemods = await command.createCodemods()

  /**
   * 1. Publish config/paymos.ts
   */
  await codemods.makeUsingStub(stubsRoot, 'config/paymos.stub', {})

  /**
   * 2. Register the Paymos service provider in adonisrc.ts
   */
  await codemods.updateRcFile((rcFile: { addProvider(provider: string): void }) => {
    rcFile.addProvider('@paymos/adonisjs/paymos_provider')
  })

  /**
   * 3. Define Paymos environment variables in .env and .env.example
   */
  await codemods.defineEnvVariables(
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

  /**
   * 4. Register environment variable validations in start/env.ts
   */
  await codemods.defineEnvValidations({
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
}
