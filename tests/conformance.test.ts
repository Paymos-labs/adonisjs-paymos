import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  PaymosApiError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  assertValidWebhookSignature,
  buildWebhookSignatureHeader,
  canonicalizeQuery,
  computeBodyHash,
  constructWebhookEvent,
  parseProblemDetails,
  parseWebhookPayload,
  parseWebhookSignatureHeader,
  signRequest,
  signWebhookPayload,
  verifyWebhookSignature,
} from '../index.js'

const POST_SIGNING_VECTOR = {
  api_key: 'pk_test_key',
  api_secret: 'sk_test_secret',
  timestamp: '1700000000',
  method: 'POST',
  path: '/v1/invoices',
  query: '',
  body: '{"amount":"10.00"}',
  body_sha256: 'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53',
  signature: 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
  authorization: 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
} as const

const POST_EMPTY_BODY_VECTOR = {
  api_key: 'pk_test_key',
  api_secret: 'sk_test_secret',
  timestamp: '1700000000',
  method: 'POST',
  path: '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
  query: '',
  body: '',
  body_sha256: '',
  signature: '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
  authorization: 'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
} as const

const GET_QUERY_SIGNING_VECTOR = {
  api_key: 'pk_test_key',
  api_secret: 'sk_test_secret',
  timestamp: '1700000000',
  method: 'GET',
  path: '/v1/invoices',
  query: '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
  body: '',
  signature: 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
} as const

const DUAL_V1_WEBHOOK_VECTOR = {
  secret: 'whsec_test_secret',
  timestamp: 1700000000,
  now: 1700000000,
  tolerance_seconds: 300,
  raw_body:
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
  signature: '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
  header:
    't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
} as const

const TON_WEBHOOK_SECRET = 'whsec_sdk_fixture'
const TON_WEBHOOK_NOW = 1700000000

interface TonVector {
  name: string
  event_id: string
  event_type: string
  version: number
  header: string
  raw_body: string
  expect: Array<{ path: string[]; value: unknown }>
}

const TON_WEBHOOK_VECTORS: readonly TonVector[] = [
  {
    name: 'invoice_raw',
    event_id: 'evt_invoice_raw',
    event_type: 'invoice.paid',
    version: 1,
    header:
      't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c',
    raw_body:
      '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    expect: [
      {
        path: ['payment', 'address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['payment', 'contract_address'],
        value: '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
      },
      { path: ['payment', 'expected'], value: '10.50' },
      { path: ['payment', 'network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'withdrawal_raw',
    event_id: 'evt_withdrawal_raw',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26',
    raw_body:
      '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expect: [
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'refund_raw',
    event_id: 'evt_refund_raw',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649',
    raw_body:
      '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
    expect: [
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['first_sender'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
      { path: ['invoice_id'], value: 'inv_1' },
      { path: ['mode'], value: 'overpayment' },
      { path: ['external_order_id'], value: 'refund-order-1' },
      { path: ['is_final'], value: true },
      { path: ['created_at'], value: 1700000000 },
      { path: ['completed_at'], value: 1700000000 },
    ],
  },
  {
    name: 'channel_deposit_raw',
    event_id: 'evt_channel_deposit_raw',
    event_type: 'payment_channel.deposit.confirmed',
    version: 1,
    header:
      't=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b',
    raw_body:
      '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expect: [
      {
        path: ['contract_address'],
        value: '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
      },
      {
        path: ['source_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['gross'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'invoice_friendly',
    event_id: 'evt_invoice_friendly',
    event_type: 'invoice.paid',
    version: 1,
    header:
      't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3',
    raw_body:
      '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    expect: [
      {
        path: ['payment', 'address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['payment', 'contract_address'],
        value: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
      },
      { path: ['payment', 'expected'], value: '10.50' },
      { path: ['payment', 'network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'withdrawal_friendly',
    event_id: 'evt_withdrawal_friendly',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e',
    raw_body:
      '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expect: [
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'refund_friendly',
    event_id: 'evt_refund_friendly',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b',
    raw_body:
      '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    expect: [
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['first_sender'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
      { path: ['invoice_id'], value: 'inv_1' },
      { path: ['mode'], value: 'overpayment' },
      { path: ['external_order_id'], value: 'refund-order-1' },
      { path: ['is_final'], value: true },
      { path: ['created_at'], value: 1700000000 },
      { path: ['completed_at'], value: 1700000000 },
      { path: ['type'], value: 'refund' },
      { path: ['project_id'], value: 'prj_1' },
    ],
  },
  {
    name: 'channel_deposit_friendly',
    event_id: 'evt_channel_deposit_friendly',
    event_type: 'payment_channel.deposit.confirmed',
    version: 1,
    header:
      't=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3',
    raw_body:
      '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expect: [
      {
        path: ['contract_address'],
        value: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
      },
      {
        path: ['source_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['gross'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'invoice_v1',
    event_id: 'evt_invoice_v1',
    event_type: 'invoice.paid',
    version: 1,
    header:
      't=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196',
    raw_body:
      '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    expect: [
      {
        path: ['payment', 'address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['payment', 'contract_address'],
        value: '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
      },
      { path: ['payment', 'expected'], value: '10.50' },
      { path: ['payment', 'network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'withdrawal_v1',
    event_id: 'evt_withdrawal_v1',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63',
    raw_body:
      '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expect: [
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'refund_v1',
    event_id: 'evt_refund_v1',
    event_type: 'withdrawal.completed',
    version: 1,
    header:
      't=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba',
    raw_body:
      '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expect: [
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['first_sender'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
      { path: ['type'], value: 'refund' },
      { path: ['invoice_id'], value: 'inv_1' },
    ],
  },
  {
    name: 'channel_deposit_v1',
    event_id: 'evt_channel_deposit_v1',
    event_type: 'payment_channel.deposit.confirmed',
    version: 1,
    header:
      't=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557',
    raw_body:
      '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    expect: [
      {
        path: ['contract_address'],
        value: '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
      },
      {
        path: ['source_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      {
        path: ['destination_address'],
        value: '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e',
      },
      { path: ['gross'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'invoice_v2',
    event_id: 'evt_invoice_v2',
    event_type: 'invoice.paid',
    version: 2,
    header:
      't=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea',
    raw_body:
      '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    expect: [
      {
        path: ['payment', 'address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['payment', 'contract_address'],
        value: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
      },
      { path: ['payment', 'expected'], value: '10.50' },
      { path: ['payment', 'network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'withdrawal_v2',
    event_id: 'evt_withdrawal_v2',
    event_type: 'withdrawal.completed',
    version: 2,
    header:
      't=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5',
    raw_body:
      '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expect: [
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
  {
    name: 'refund_v2',
    event_id: 'evt_refund_v2',
    event_type: 'withdrawal.completed',
    version: 2,
    header:
      't=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276',
    raw_body:
      '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expect: [
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['first_sender'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['amount'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
      { path: ['type'], value: 'refund' },
      { path: ['invoice_id'], value: 'inv_1' },
    ],
  },
  {
    name: 'channel_deposit_v2',
    event_id: 'evt_channel_deposit_v2',
    event_type: 'payment_channel.deposit.confirmed',
    version: 2,
    header:
      't=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f',
    raw_body:
      '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expect: [
      {
        path: ['contract_address'],
        value: 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs',
      },
      {
        path: ['source_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      {
        path: ['destination_address'],
        value: 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
      },
      { path: ['gross'], value: '10.50' },
      { path: ['network'], value: 'TON' },
      { path: ['is_test'], value: false },
    ],
  },
] as const

function getByPath(root: Record<string, unknown>, segments: readonly string[]): unknown {
  let cursor: unknown = root
  for (const key of segments) {
    if (cursor === null || typeof cursor !== 'object') {
      return undefined
    }
    cursor = (cursor as Record<string, unknown>)[key]
  }
  return cursor
}

describe('Paymos SDK Conformance Vectors', () => {
  it('matches post_signing vector exactly', () => {
    const bodyHash = computeBodyHash(POST_SIGNING_VECTOR.body)
    expect(bodyHash).toBe(POST_SIGNING_VECTOR.body_sha256)

    const signed = signRequest({
      apiKey: POST_SIGNING_VECTOR.api_key,
      apiSecret: POST_SIGNING_VECTOR.api_secret,
      timestamp: POST_SIGNING_VECTOR.timestamp,
      method: POST_SIGNING_VECTOR.method,
      path: POST_SIGNING_VECTOR.path,
      query: POST_SIGNING_VECTOR.query,
      body: POST_SIGNING_VECTOR.body,
    })

    expect(signed.bodyHash).toBe(POST_SIGNING_VECTOR.body_sha256)
    expect(signed.signature).toBe(POST_SIGNING_VECTOR.signature)
    expect(signed.authorization).toBe(POST_SIGNING_VECTOR.authorization)
    expect(signed.headers).toEqual({
      Authorization: POST_SIGNING_VECTOR.authorization,
      'X-Request-Timestamp': POST_SIGNING_VECTOR.timestamp,
    })
  })

  it('matches post_empty_body_signing vector exactly (empty body hashes to empty string)', () => {
    expect(computeBodyHash('')).toBe('')
    expect(computeBodyHash(new Uint8Array(0))).toBe('')
    expect(computeBodyHash(undefined)).toBe('')

    const signed = signRequest({
      apiKey: POST_EMPTY_BODY_VECTOR.api_key,
      apiSecret: POST_EMPTY_BODY_VECTOR.api_secret,
      timestamp: POST_EMPTY_BODY_VECTOR.timestamp,
      method: POST_EMPTY_BODY_VECTOR.method,
      path: POST_EMPTY_BODY_VECTOR.path,
      query: POST_EMPTY_BODY_VECTOR.query,
      body: POST_EMPTY_BODY_VECTOR.body,
    })

    expect(signed.bodyHash).toBe('')
    expect(signed.stringToSign.endsWith('\n')).toBe(true)
    expect(signed.signature).toBe(POST_EMPTY_BODY_VECTOR.signature)
    expect(signed.authorization).toBe(POST_EMPTY_BODY_VECTOR.authorization)
  })

  it('matches get_query_signing vector with sorted RFC 3986 keys and repeated values', () => {
    const canonical = canonicalizeQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    })
    expect(canonical).toBe(GET_QUERY_SIGNING_VECTOR.query)

    const signed = signRequest({
      apiKey: GET_QUERY_SIGNING_VECTOR.api_key,
      apiSecret: GET_QUERY_SIGNING_VECTOR.api_secret,
      timestamp: GET_QUERY_SIGNING_VECTOR.timestamp,
      method: GET_QUERY_SIGNING_VECTOR.method,
      path: GET_QUERY_SIGNING_VECTOR.path,
      query: canonical,
      body: GET_QUERY_SIGNING_VECTOR.body,
    })

    expect(signed.signature).toBe(GET_QUERY_SIGNING_VECTOR.signature)
  })

  it('matches dual-v1 webhook rotation vector and replay window', () => {
    const digest = signWebhookPayload(
      DUAL_V1_WEBHOOK_VECTOR.secret,
      DUAL_V1_WEBHOOK_VECTOR.timestamp,
      DUAL_V1_WEBHOOK_VECTOR.raw_body,
    )
    expect(digest).toBe(DUAL_V1_WEBHOOK_VECTOR.signature)

    const parsed = parseWebhookSignatureHeader(DUAL_V1_WEBHOOK_VECTOR.header)
    expect(parsed).not.toBeNull()
    expect(parsed?.timestamp).toBe(1700000000)
    expect(parsed?.signatures).toHaveLength(2)

    const details = assertValidWebhookSignature(
      DUAL_V1_WEBHOOK_VECTOR.raw_body,
      DUAL_V1_WEBHOOK_VECTOR.header,
      DUAL_V1_WEBHOOK_VECTOR.secret,
      {
        nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now,
        toleranceSeconds: DUAL_V1_WEBHOOK_VECTOR.tolerance_seconds,
      },
    )
    expect(details).toEqual({
      timestamp: 1700000000,
      matchedIndex: 1,
      signatureCount: 2,
      skewSeconds: 0,
    })

    const event = constructWebhookEvent(
      DUAL_V1_WEBHOOK_VECTOR.raw_body,
      DUAL_V1_WEBHOOK_VECTOR.header,
      DUAL_V1_WEBHOOK_VECTOR.secret,
      {
        nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now,
        toleranceSeconds: DUAL_V1_WEBHOOK_VECTOR.tolerance_seconds,
      },
    )
    expect(event.event_id).toBe('evt_123')
    expect(event.event_type).toBe('invoice.paid')
    expect(event.data).toEqual({ invoice_id: 'inv_123' })

    // Outside replay window fails closed
    expect(
      verifyWebhookSignature(
        DUAL_V1_WEBHOOK_VECTOR.raw_body,
        DUAL_V1_WEBHOOK_VECTOR.header,
        DUAL_V1_WEBHOOK_VECTOR.secret,
        {
          nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now + 301,
          toleranceSeconds: 300,
        },
      ),
    ).toBe(false)

    // Helper builds valid dual-v1 rotation header
    const rotatedHeader = buildWebhookSignatureHeader({
      secret: 'whsec_old_secret',
      secondarySecret: DUAL_V1_WEBHOOK_VECTOR.secret,
      timestamp: DUAL_V1_WEBHOOK_VECTOR.timestamp,
      rawBody: DUAL_V1_WEBHOOK_VECTOR.raw_body,
    })
    expect(
      verifyWebhookSignature(
        DUAL_V1_WEBHOOK_VECTOR.raw_body,
        rotatedHeader,
        DUAL_V1_WEBHOOK_VECTOR.secret,
        { nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now },
      ),
    ).toBe(true)
  })

  it('handles webhook edge cases: uppercase hex, malformed t=, trailing commas, future skew, empty secrets, invalid UTF-8', () => {
    const validSig = DUAL_V1_WEBHOOK_VECTOR.signature
    const upperHeader = `t=${DUAL_V1_WEBHOOK_VECTOR.timestamp},v1=${validSig.toUpperCase()}`

    // Uppercase hex v1 is valid
    expect(
      verifyWebhookSignature(
        DUAL_V1_WEBHOOK_VECTOR.raw_body,
        upperHeader,
        DUAL_V1_WEBHOOK_VECTOR.secret,
        { nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now },
      ),
    ).toBe(true)

    // Negative, huge unsafe, float, leading-zero timestamps and trailing commas all fail closed
    const badHeaders = [
      `t=-1,v1=${validSig}`,
      `t=99999999999999999999,v1=${validSig}`,
      `t=1700000000.5,v1=${validSig}`,
      `t=01700000000,v1=${validSig}`,
      `t=1700000000,v1=${validSig},`,
      `,t=1700000000,v1=${validSig}`,
      `t=1700000000,v1=${validSig.slice(0, 62)}`,
    ]
    for (const badHeader of badHeaders) {
      expect(parseWebhookSignatureHeader(badHeader), `Expected null for ${badHeader}`).toBeNull()
      expect(
        verifyWebhookSignature(
          DUAL_V1_WEBHOOK_VECTOR.raw_body,
          badHeader,
          DUAL_V1_WEBHOOK_VECTOR.secret,
          { nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now },
        ),
      ).toBe(false)
    }

    // Future timestamp skew beyond tolerance fails closed
    expect(() =>
      assertValidWebhookSignature(
        DUAL_V1_WEBHOOK_VECTOR.raw_body,
        `t=${DUAL_V1_WEBHOOK_VECTOR.timestamp},v1=${validSig}`,
        DUAL_V1_WEBHOOK_VECTOR.secret,
        {
          nowSeconds: DUAL_V1_WEBHOOK_VECTOR.timestamp - 301,
          toleranceSeconds: 300,
        },
      ),
    ).toThrow(PaymosWebhookSignatureError)

    // Empty and whitespace-only secrets fail closed
    for (const badSecret of ['', '   ', '\t\n', undefined, null]) {
      expect(() =>
        assertValidWebhookSignature(
          DUAL_V1_WEBHOOK_VECTOR.raw_body,
          DUAL_V1_WEBHOOK_VECTOR.header,
          badSecret,
          { nowSeconds: DUAL_V1_WEBHOOK_VECTOR.now },
        ),
      ).toThrow(PaymosWebhookSignatureError)
    }

    // Invalid UTF-8 bytes are rejected by parseWebhookPayload
    expect(() => parseWebhookPayload(Buffer.from([0xff, 0xfe, 0xfd]))).toThrow(
      PaymosWebhookPayloadError,
    )
  })

  it.each(TON_WEBHOOK_VECTORS)(
    'verifies and parses TON webhook vector: $name',
    (vector) => {
      expect(
        verifyWebhookSignature(vector.raw_body, vector.header, TON_WEBHOOK_SECRET, {
          nowSeconds: TON_WEBHOOK_NOW,
          toleranceSeconds: 300,
        }),
      ).toBe(true)

      const event = constructWebhookEvent(vector.raw_body, vector.header, TON_WEBHOOK_SECRET, {
        nowSeconds: TON_WEBHOOK_NOW,
        toleranceSeconds: 300,
      })

      expect(event.event_id).toBe(vector.event_id)
      expect(event.event_type).toBe(vector.event_type)
      expect(event.version).toBe(vector.version)

      for (const assertion of vector.expect) {
        expect(getByPath(event.data, assertion.path)).toEqual(assertion.value)
      }
    },
  )

  it('parses flat and multi-error RFC 7807 problem_details vectors', () => {
    const flatBody = JSON.stringify({
      type: 'about:blank',
      title: 'Conflict',
      status: 409,
      detail: 'Conflict.',
      code: 'conflict',
      field: 'client_request_id',
    })
    const flatParsed = parseProblemDetails(flatBody)
    expect(flatParsed).toEqual({
      type: 'about:blank',
      title: 'Conflict',
      status: 409,
      detail: 'Conflict.',
      code: 'conflict',
      field: 'client_request_id',
    })

    const flatError = new PaymosApiError(409, flatBody)
    expect(flatError.status).toBe(409)
    expect(flatError.code).toBe('conflict')
    expect(flatError.field).toBe('client_request_id')
    expect(flatError.errors).toEqual([])

    const multiBody = JSON.stringify({
      type: 'about:blank',
      title: 'Bad Request',
      status: 400,
      detail: 'Validation failed.',
      code: 'validation_failed',
      errors: [
        {
          code: 'field_required',
          field: 'address',
          message: 'Required.',
        },
      ],
    })
    const multiError = new PaymosApiError(400, multiBody)
    expect(multiError.status).toBe(400)
    expect(multiError.code).toBe('validation_failed')
    expect(multiError.errors).toEqual([
      { code: 'field_required', field: 'address', message: 'Required.' },
    ])
    expect(multiError.message).toContain('address: Required.')
  })

  it('stays in exact sync with ../sdk-conformance/contract.json when present in monorepo', () => {
    const monorepoContractPath = resolve(
      process.cwd(),
      '..',
      'sdk-conformance',
      'contract.json',
    )
    if (!existsSync(monorepoContractPath)) {
      return
    }
    const contract = JSON.parse(readFileSync(monorepoContractPath, 'utf8')) as {
      vectors: {
        post_signing: typeof POST_SIGNING_VECTOR
        post_empty_body_signing: typeof POST_EMPTY_BODY_VECTOR
        get_query_signing: typeof GET_QUERY_SIGNING_VECTOR
        webhook: typeof DUAL_V1_WEBHOOK_VECTOR
        ton_webhooks: { secret: string; now: number; vectors: TonVector[] }
      }
    }

    expect(contract.vectors.post_signing.signature).toBe(POST_SIGNING_VECTOR.signature)
    expect(contract.vectors.post_empty_body_signing.signature).toBe(
      POST_EMPTY_BODY_VECTOR.signature,
    )
    expect(contract.vectors.get_query_signing.signature).toBe(GET_QUERY_SIGNING_VECTOR.signature)
    expect(contract.vectors.webhook.header).toBe(DUAL_V1_WEBHOOK_VECTOR.header)
    expect(contract.vectors.ton_webhooks.secret).toBe(TON_WEBHOOK_SECRET)
    expect(contract.vectors.ton_webhooks.now).toBe(TON_WEBHOOK_NOW)
    expect(contract.vectors.ton_webhooks.vectors).toHaveLength(TON_WEBHOOK_VECTORS.length)
  })
})
