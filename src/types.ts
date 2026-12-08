/** The 4 accepted stablecoins on Paymos. XAUT is gold-backed and listed separately. */
export const PAYMOS_STABLECOINS = ['USDT', 'USDC', 'USD1', 'DAI'] as const

/** The 1 accepted gold-backed asset on Paymos. */
export const PAYMOS_GOLD_BACKED_ASSETS = ['XAUT'] as const

/** All 5 accepted crypto assets on Paymos (4 stablecoins + 1 gold-backed asset XAUT). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const

/** All 13 mainnet networks supported for deposits on Paymos. */
export const PAYMOS_DEPOSIT_NETWORKS = [
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'PLASMA',
  'SUI',
] as const

/** All 11 mainnet networks supported for withdrawals on Paymos (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
] as const

/** Mainnet networks supported for deposits only (withdrawals are not supported on these rails). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ['NEAR', 'SUI'] as const

export const PAYMOS_INVOICE_STATUSES = [
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
] as const

export const PAYMOS_WITHDRAWAL_STATUSES = [
  'created',
  'pending_review',
  'signed',
  'cancelling',
  'completed',
  'failed',
  'cancelled',
] as const

export const PAYMOS_PAYMENT_CHANNEL_STATUSES = ['active', 'blocked', 'provisioning'] as const

export const PAYMOS_REFUND_MODES = ['full', 'overpayment'] as const

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number]
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number]
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number]
export type DepositNetworkCode = (typeof PAYMOS_DEPOSIT_NETWORKS)[number] | (string & {})
export type WithdrawalNetworkCode = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number] | (string & {})
export type InvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {})
export type WithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number] | (string & {})
export type PaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number] | (string & {})
export type PaymentChannelNetworkStatus = 'provisioning' | 'active' | (string & {})
export type PaymentChannelDepositStatus = 'confirming' | 'reorged' | 'confirmed' | (string & {})
export type RefundMode = (typeof PAYMOS_REFUND_MODES)[number]
export type PaymosCredentialScope = 'payment' | 'payout'

export type PaymosWebhookEventType =
  | 'invoice.awaiting_payment'
  | 'invoice.confirming'
  | 'invoice.underpaid_waiting'
  | 'invoice.paid'
  | 'invoice.paid_over'
  | 'invoice.underpaid'
  | 'invoice.expired'
  | 'invoice.cancelled'
  | 'invoice.paid_late'
  | 'withdrawal.created'
  | 'withdrawal.processing'
  | 'withdrawal.completed'
  | 'withdrawal.failed'
  | 'withdrawal.cancelled'
  | 'withdrawal.completion_rewound'
  | 'payment_channel.deposit.confirming'
  | 'payment_channel.deposit.reorged'
  | 'payment_channel.deposit.confirmed'
  | (string & {})

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string
  event_type: PaymosWebhookEventType
  version: number
  occurred_at: number
  data: TData
  [key: string]: unknown
}

export interface InvoiceProduct {
  title: string
  description?: string | null
  quantity: number
  unit_amount: string
}

export interface InvoiceOrder {
  external_id: string
  client_id?: string
  amount: string
  currency: string
  network?: DepositNetworkCode
  products?: InvoiceProduct[]
}

export interface InvoiceTransfer {
  tx_hash: string
  amount: string
  status: 'confirming' | 'confirmed' | (string & {})
  created_at: number
  confirmed_at?: number
  required_confirmations?: number
  estimated_confirmation_at?: number
  explorer_url?: string
}

export interface InvoicePayment {
  currency: string
  network: DepositNetworkCode
  chain_id?: number
  contract_address?: string
  expected: string
  address?: string
  exchange_rate?: string
  paid?: string
  remaining?: string
  fee?: string
  net?: string
  transfers?: InvoiceTransfer[]
}

export interface Invoice {
  invoice_id: string
  project_id: string
  status: InvoiceStatus
  is_final: boolean
  is_test: boolean
  payment_url: string
  order: InvoiceOrder
  payment?: InvoicePayment
  created_at: number
  updated_at: number
  expires_at?: number
  completed_at?: number
  paid_late_at?: number | null
}

export interface InvoiceListItem {
  invoice_id: string
  project_id: string
  external_order_id: string
  client_id?: string
  status: InvoiceStatus
  is_final: boolean
  is_test: boolean
  amount: string
  currency: string
  network?: DepositNetworkCode
  created_at: number
  expires_at?: number
  completed_at?: number
  paid_late_at?: number | null
}

export interface InvoiceListPage {
  items: InvoiceListItem[]
  next_cursor: string | null
}

export interface CreateInvoiceInput {
  project_id: string
  amount: string
  currency: string
  external_order_id: string
  /**
   * Optional deposit network lock for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: DepositNetworkCode | null
  customer_fee_percent?: number | null
  client_id?: string | null
  products?: readonly InvoiceProduct[] | null
}

export interface ConfirmPaymentInput {
  currency: string
  network: DepositNetworkCode
}

export interface ListInvoicesParams {
  project_id?: string
  limit?: number
  cursor?: string
  status?: InvoiceStatus | readonly InvoiceStatus[]
  external_order_id?: string
  created_from?: number
  created_to?: number
}

export interface PaymentChannelToken {
  symbol: string
  minimum_deposit?: string
}

export interface PaymentChannelNetwork {
  network: DepositNetworkCode
  status: PaymentChannelNetworkStatus
  address?: string
  tokens: PaymentChannelToken[]
}

export interface PaymentChannel {
  id: string
  project_id: string
  external_id: string
  status: PaymentChannelStatus
  is_accepting_payments: boolean
  is_fully_provisioned: boolean
  is_test: boolean
  applied_fee_percent: number
  customer_fee_percent: number
  networks: PaymentChannelNetwork[]
  created_at: number
  updated_at: number
}

export interface PaymentChannelListPage {
  items: PaymentChannel[]
  next_cursor: string | null
}

export interface CreatePaymentChannelInput {
  project_id: string
  external_id: string
}

export interface ListPaymentChannelsParams {
  project_id?: string
  external_id?: string
  status?: PaymentChannelStatus | readonly PaymentChannelStatus[]
  limit?: number
  cursor?: string
}

export interface PaymentChannelDeposit {
  id: string
  payment_channel_id: string
  project_id: string
  payment_channel_external_id: string
  status: PaymentChannelDepositStatus
  is_final: boolean
  is_test: boolean
  currency: string
  network: DepositNetworkCode
  chain_id: number
  contract_address?: string
  gross: string
  fee: string
  net: string
  applied_fee_percent: number
  customer_fee_percent: number
  tx_hash: string
  transfer_id: string
  source_address?: string
  destination_address: string
  block_height: number
  first_included_block_timestamp?: number
  explorer_url?: string
  created_at: number
  updated_at: number
  confirmed_at?: number
}

export type PaymentChannelDepositFeedBlockageReason =
  | 'booked_auth_missing'
  | 'inconsistent'
  | 'deposit_missing'
  | 'channel_missing'
  | 'transfer_missing'
  | 'not_confirmed'
  | (string & {})

export interface PaymentChannelDepositFeedBlockage {
  deposit_id: string
  reason: PaymentChannelDepositFeedBlockageReason
}

export interface PaymentChannelDepositFeedPage {
  items: PaymentChannelDeposit[]
  next_cursor: string
  blocked?: PaymentChannelDepositFeedBlockage
}

export interface ListPaymentChannelDepositsParams {
  limit?: number
  cursor?: string
  project_id?: string
  payment_channel_id?: string
  confirmed_from?: number
}

export interface CreateRefundInput {
  invoice_id: string
  mode: RefundMode
  /** Required idempotency key (1-200 UTF-16 code units). */
  external_order_id: string
}

export interface Refund {
  withdrawal_id: string
  invoice_id: string
  project_id: string
  type: 'refund'
  mode: RefundMode
  external_order_id: string
  status: WithdrawalStatus
  is_final: boolean
  is_test: boolean
  amount: string
  fee?: string
  currency: string
  network: DepositNetworkCode
  destination_address: string
  first_sender: string
  tx_hash?: string
  explorer_url?: string
  created_at: number
  completed_at?: number
  failed_at?: number
  cancelled_at?: number
}

export interface RefundListPage {
  items: Refund[]
  next_cursor: string | null
}

export interface ListRefundsParams {
  invoice_id?: string
  status?: WithdrawalStatus | readonly WithdrawalStatus[]
  created_from?: string
  created_to?: string
  cursor?: string
  limit?: number
}

export interface PaymosBalance {
  currency: string
  available: string
}

export interface CreateWithdrawalInput {
  destination_address: string
  network: WithdrawalNetworkCode
  currency: string
  amount: string
  external_order_id: string
}

export interface Withdrawal {
  withdrawal_id: string
  external_order_id: string
  status: WithdrawalStatus
  is_final: boolean
  is_test: boolean
  amount: string
  fee?: string
  currency: string
  network: WithdrawalNetworkCode
  destination_address: string
  tx_hash?: string
  explorer_url?: string
  created_at: number
  completed_at?: number
  failed_at?: number
  cancelled_at?: number
}

export type WithdrawalListItem = Omit<Withdrawal, 'tx_hash' | 'explorer_url'>

export interface WithdrawalListPage {
  items: WithdrawalListItem[]
  next_cursor: string | null
}

export interface ListWithdrawalsParams {
  limit?: number
  cursor?: string
  status?: WithdrawalStatus | readonly WithdrawalStatus[]
  external_order_id?: string
  created_from?: number
  created_to?: number
}

export interface PaymosServerTime {
  server_time: number
}

export interface PaymosProblemError {
  code: string
  field?: string | null
  message: string
}

export interface PaymosProblemDetails {
  type?: string
  title?: string
  status?: number
  detail?: string
  code?: string
  field?: string | null
  errors?: PaymosProblemError[]
  trace_id?: string
}

export interface PaymosRetryOptions {
  /** Maximum number of retry attempts. Defaults to `2`. */
  maxRetries?: number
  /** Initial exponential backoff delay in milliseconds. Defaults to `150`. */
  baseDelayMs?: number
}

export interface RequestCallOptions {
  signal?: AbortSignal
}

export type QueryParamValue =
  | string
  | number
  | readonly (string | number)[]
  | null
  | undefined

export type QueryParamsInput = Record<string, QueryParamValue> | URLSearchParams

export interface PaymosRequestOptions {
  method: 'GET' | 'POST' | 'HEAD' | 'OPTIONS'
  path: string
  query?: QueryParamsInput | string
  body?: unknown
  scope?: PaymosCredentialScope
  /** When `true`, sends an unauthenticated request without `Authorization` or `X-Request-Timestamp`. */
  anonymous?: boolean
  maxRetries?: number
  signal?: AbortSignal
}
