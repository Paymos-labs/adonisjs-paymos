import type { ApplicationService } from '@adonisjs/core/types'
import { PaymosClient } from '../src/client.js'
import {
  defineConfig,
  type PaymosConfig,
  type ResolvedPaymosConfig,
} from '../src/define_config.js'
import type { PaymosWebhookEvent } from '../src/types.js'

declare module '@adonisjs/core/types' {
  export interface ContainerBindings {
    paymos: PaymosClient
  }
}

declare module '@adonisjs/core/http' {
  interface HttpContext {
    paymosWebhookEvent?: PaymosWebhookEvent
    paymosWebhookRawBody?: string
  }

  interface Request {
    paymosWebhookEvent?: PaymosWebhookEvent
    paymosWebhookRawBody?: string
  }
}

/**
 * AdonisJS v6 service provider registering the singleton `paymos` client
 * (`PaymosClient`) into the application IoC container.
 */
export class PaymosProvider {
  constructor(protected app: ApplicationService) {}

  register(): void {
    this.app.container.singleton('paymos', () => {
      const config = this.app.config.get<PaymosConfig | ResolvedPaymosConfig>('paymos')
      const resolved = defineConfig(config)
      return new PaymosClient(resolved)
    })

    this.app.container.singleton(PaymosClient, async (resolver) => {
      return resolver.make('paymos')
    })
  }
}

export default PaymosProvider
