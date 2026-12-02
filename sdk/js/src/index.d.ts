/**
 * Type definitions for the Radix testnet `/rpc/v1` client.
 *
 * The node's JSON is the contract; these types describe the SDK's view of it.
 * Fields the node may add are not modelled here, and no parser rejects an added
 * field (additive changes are explicitly backwards compatible).
 */

export const PAGE_DEFAULT: 50;
export const PAGE_MAX: 200;
export const CURSOR_MAX_BYTES: 512;
export const ATOMS_PER_UNIT: 100;
export const DEFAULT_TIMEOUT_MS: number;
export const MAX_RETRIES: number;
export const SDK_VERSION: string;

export interface ErrorDetail {
  status?: number | null;
  code?: string | null;
  requestId?: string | null;
  retryAfter?: number | null;
  headers?: Record<string, string>;
  payload?: unknown;
}

export class RadixError extends Error {
  status: number | null;
  code: string | null;
  requestId: string | null;
  retryAfter: number | null;
  headers: Record<string, string>;
  payload: unknown;
  toJSON(): Record<string, unknown>;
}
export class TransportError extends RadixError {}
export class InsecureTransportError extends RadixError {}
export class AuthenticationError extends RadixError {}
export class BadRequestError extends RadixError {}
export class StaleCursorError extends BadRequestError {}
export class OperationRejectedError extends RadixError {}
export class NotFoundError extends RadixError {}
export class MethodNotAllowedError extends RadixError {
  /** The methods the route does answer, from the `Allow` header. */
  readonly allowed: string[];
}
export class RateLimitedError extends RadixError {}
export class ServerError extends RadixError {}
export class RequestTimeoutError extends RadixError {}
export class RequestTooLargeError extends RadixError {}
export class UnsupportedMediaTypeError extends RadixError {}
export class ConfirmationTimeout extends RadixError {
  lastEntry: HistoryEntry | null;
}
export class DepositTimeout extends RadixError {
  lastAccount: Account | null;
}
export class AddressFormatError extends Error {}

export interface ValidatedAddress {
  text: string;
  kind: 'payment' | 'meta';
  network: string;
  version: number;
  payloadBytes: number;
}

export function verifyAddress(
  text: string,
  options?: { network?: string },
): ValidatedAddress;
export function expectedAddressLength(kind: 'payment' | 'meta', network?: string): number;
export function addressKind(text: unknown): 'payment' | 'meta' | null;
export function isMetaAddress(text: unknown): boolean;
export function verifyRecipient(text: string, options?: { network?: string }): ValidatedAddress;

export interface ApiResponse {
  status: number;
  body: unknown;
  headers: Record<string, string>;
  requestId: string | null;
  rateLimit: RateLimitInfo | null;
}

export interface RateLimitInfo {
  scope: 'ip' | 'token' | string;
  limit: number;
  remaining: number;
  resetSeconds: number;
  policy: string;
}

export interface Page<T> {
  items: T[];
  limit: number;
  count: number;
  hasMore: boolean;
  nextCursor: string | null;
  maxLimit: number;
}

export interface RouteSpec {
  path: string;
  methods: string[];
  auth: boolean;
  paginated: boolean;
  purpose: string;
  spends_from_wallet?: boolean;
}

export interface Descriptor {
  banner: string;
  contract: {
    name: string;
    version: number;
    path: string;
    status: string;
    documented: string;
    compatibility: string;
  };
  versions: Record<string, unknown>;
  auth: {
    scheme: string;
    header: string;
    configured: boolean;
    required: string[];
    optional: string[];
    limits: string;
  };
  tls: { enabled: boolean };
  node: { version: string; bind: string };
  limits: {
    rate: { ip: { burst: number; per_minute: number }; token: { burst: number; per_minute: number } };
    page: { default: number; max: number; cursor_max_bytes: number };
    request_body_bytes: number;
    connections: number;
  };
  deprecated: Record<string, unknown>;
  routes: RouteSpec[];
  [key: string]: unknown;
}

export interface Block {
  height: number;
  hash: string;
  nonce: number;
  transactions: number;
  timestamp: number;
}

export interface MempoolEntry {
  id: string;
  txid: string;
  fee: number;
  outputs: number;
  value: number;
  replaceable: boolean;
}

export interface HistoryEntry {
  status: 'confirmed' | 'pending';
  height: number | null;
  timestamp: number | null;
  fee: number;
  value: number;
  outputs: number;
  id: string;
  txid: string;
  confirmations: number;
  label: string | null;
  replaceable: boolean;
}

export interface Account {
  index: number;
  name: string;
  /** A 16-hex display id; NOT a payment address. */
  short: string;
  /** The published receive address: a `rtxm1...` meta-address, 5010 characters. */
  address: string;
  balance: number;
  notes: number;
  spent: boolean;
}

export interface Contact {
  name: string;
  address: string;
}

export interface TransactionPolicy {
  enabled: boolean;
  refusal: string | null;
  short: string | null;
  route: string | null;
}

export interface Status {
  banner: string;
  version: string;
  privacy: { mode: string; confidential: boolean; ring: number; claim: string };
  height: number;
  tip: string;
  anchor: string;
  blocks: number;
  mempool: number;
  outputs: number;
  supply: Record<string, number>;
  burned: Record<string, unknown>;
  finality: Record<string, unknown>;
  pool: number;
  fees: Record<string, unknown>;
  p2p: Record<string, unknown>;
  wallet: Record<string, unknown>;
  faucet: { address: string; full_address: string; balance: number; notes: number; accounts: number };
  backend: string;
  parameters: { q: number; depth: number; tag_rows: number; ring: number };
  legacy: Record<string, unknown>;
  api: { version: string; contract: number; auth: { scheme: string; configured: boolean }; tls: { enabled: boolean } };
  rpc: { bind: string; send: TransactionPolicy; replace: TransactionPolicy };
  [key: string]: unknown;
}

export interface SentTransaction {
  id: string;
  fee: number;
  amount: number;
}

export interface MinedBlock {
  height: number;
  hash: string;
  transactions: number;
}

export interface ReplacementResult {
  id: string;
  txid: string;
  replaced: string;
  replaced_txid: string;
  fee: number;
}

export interface ClientOptions {
  timeoutMs?: number;
  maxRetries?: number;
  allowInsecureCleartext?: boolean;
  fetch?: typeof fetch;
}

export type Token = string | (() => string) | null;

export class RadixClient {
  constructor(baseUrl: string, token?: Token, options?: ClientOptions);
  static fromTokenFile(tokenFile: string, baseUrl: string, options?: ClientOptions): RadixClient;
  static fromEnv(baseUrl: string, options?: ClientOptions): RadixClient;
  baseUrl: string;
  timeoutMs: number;
  maxRetries: number;
  allowInsecureCleartext: boolean;
  token: string | null;
  lastRateLimit: RateLimitInfo | null;
  lastResponse: ApiResponse | null;

  request(
    method: string,
    path: string,
    options?: { params?: Record<string, string | number | null>; jsonBody?: unknown },
  ): Promise<ApiResponse>;

  descriptor(): Promise<Descriptor>;
  status(): Promise<Status>;
  blocks(options?: { limit?: number | null; cursor?: string | null }): Promise<Page<Block>>;
  mempool(options?: { limit?: number | null; cursor?: string | null }): Promise<Page<MempoolEntry>>;
  history(options?: { limit?: number | null; cursor?: string | null }): Promise<Page<HistoryEntry>>;
  accounts(): Promise<Account[]>;
  addressbook(): Promise<Contact[]>;
  saveContact(name: string, address: string): Promise<Contact[]>;
  settings(): Promise<Record<string, unknown>>;
  updateSettings(values: Record<string, unknown>): Promise<Record<string, unknown>>;

  /** Ask the node to build, SIGN and submit a spend. The SDK never signs. */
  send(to: string, amount: number, fee?: number): Promise<SentTransaction>;
  mine(): Promise<MinedBlock>;
  submitTransaction(transaction: Record<string, unknown>): Promise<{ id: string }>;
  replaceWithTx(transactionId: string, transaction: Record<string, unknown>): Promise<ReplacementResult>;
  replaceSigned(
    transactionId: string,
    options: { to: string; amount: number; fee: number },
  ): Promise<ReplacementResult>;
  cancel(transactionId: string, options: { fee: number }): Promise<ReplacementResult>;

  iterBlocks(options?: { pageSize?: number }): AsyncGenerator<Block>;
  iterMempool(options?: { pageSize?: number }): AsyncGenerator<MempoolEntry>;
  iterHistory(options?: { pageSize?: number }): AsyncGenerator<HistoryEntry>;
}

export interface Deposit {
  account: Account;
  initialBalance: number;
  balance: number;
  received: number;
}

export interface Payment {
  sent: SentTransaction;
  confirmed: HistoryEntry;
  txid: string;
  amount: number;
}

export function receiveAddress(client: RadixClient, accountIndex?: number): Promise<Account>;
export function findHistoryEntry(
  client: RadixClient,
  reference: string | SentTransaction,
  options?: { pageSize?: number },
): Promise<HistoryEntry | null>;
export function waitForConfirmation(
  client: RadixClient,
  transaction: string | SentTransaction,
  options?: {
    minConfirmations?: number;
    timeoutMs?: number;
    intervalMs?: number;
    autoMine?: boolean;
    mineIntervalMs?: number;
  },
): Promise<HistoryEntry>;
export function sendAndConfirm(
  client: RadixClient,
  to: string,
  amount: number,
  fee?: number,
  options?: Parameters<typeof waitForConfirmation>[2],
): Promise<Payment>;
export function waitForDeposit(
  client: RadixClient,
  accountIndex?: number,
  options?: {
    minimumAtoms?: number;
    sinceBalance?: number | null;
    timeoutMs?: number;
    intervalMs?: number;
    onPoll?: ((account: Account) => void) | null;
  },
): Promise<Deposit>;

export default RadixClient;
