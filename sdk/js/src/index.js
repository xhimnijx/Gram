/**
 * JavaScript/TypeScript client for the Gram testnet `/rpc/v1` contract.
 *
 * No build step and no dependencies: this is an ES module that uses the global
 * `fetch` (Node 18+) and `node:crypto` for the address checksum. Install it by
 * copying the directory or `npm install ./sdk/js`.
 *
 * WHAT THIS CLIENT DOES NOT DO: it does not sign a transaction, and it has no
 * wallet. A spend is a SMILE tagged ring signature over 1024 members; producing it
 * needs the lattice parameters and the wallet's secret key, and both live on the
 * node by design. `send()` therefore *asks the node to build, sign and submit the
 * spend* and returns the node's id. That is the honest division of work, and each
 * README says so rather than letting a method name imply otherwise.
 *
 * The contract this implements is `docs/API-REFERENCE.md`; the frozen contract is
 * `docs/RPC.md`.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const PAGE_DEFAULT = 50;
export const PAGE_MAX = 200;
export const CURSOR_MAX_BYTES = 512;
export const ATOMS_PER_UNIT = 100;
export const DEFAULT_TIMEOUT_MS = 120_000;
export const MAX_RETRIES = 2;
export const SDK_VERSION = '0.1.0';

const USER_AGENT = `radix-sdk-js/${SDK_VERSION}`;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** Base class for every error this client raises. */
export class RadixError extends Error {
  /**
   * @param {string} message the node's own reason, verbatim
   * @param {{status?: number|null, code?: string|null, requestId?: string|null,
   *          retryAfter?: number|null, headers?: Record<string,string>, payload?: any}} [detail]
   */
  constructor(message, detail = {}) {
    super(message);
    this.name = 'RadixError';
    this.status = detail.status ?? null;
    this.code = detail.code ?? null;
    this.requestId = detail.requestId ?? null;
    this.retryAfter = detail.retryAfter ?? null;
    this.headers = detail.headers ?? {};
    this.payload = detail.payload ?? null;
  }

  /** The error as a JSON-serialisable object, for logs and UI. */
  toJSON() {
    return {
      status: this.status,
      code: this.code,
      message: this.message,
      requestId: this.requestId,
      retryAfter: this.retryAfter,
    };
  }
}

/** The request never got an answer: network, DNS, TLS or timeout. */
export class TransportError extends RadixError {}
/** A bearer token was about to travel over cleartext HTTP to a non-loopback host. */
export class InsecureTransportError extends RadixError {}
/** 401: no token, or a token this node does not know. */
export class AuthenticationError extends RadixError {}
/** 400 `bad_request` / `unknown_parameter`. */
export class BadRequestError extends RadixError {}
/** 400 `invalid_cursor`: restart from the first page. */
export class StaleCursorError extends BadRequestError {}
/** 400 `rejected`: the node understood and refused the operation. */
export class OperationRejectedError extends RadixError {}
/** 404: not a `/rpc/v1` route. */
export class NotFoundError extends RadixError {}
/** 405: the route exists but does not answer this method. */
export class MethodNotAllowedError extends RadixError {
  /** The methods the route does answer, from the `Allow` header. */
  get allowed() {
    const raw = header(this.headers, 'allow') ?? '';
    return raw.split(',').map((part) => part.trim()).filter(Boolean);
  }
}
/** 429: a rate-limit budget is exhausted (`retryAfter` says when to come back). */
export class RateLimitedError extends RadixError {}
/** 5xx, including 503 `auth_not_configured`. */
export class ServerError extends RadixError {}
/** 408: the body did not arrive in time. */
export class RequestTimeoutError extends RadixError {}
/** 413: the body exceeded the node's 1 MiB bound. */
export class RequestTooLargeError extends RadixError {}
/** 415: a POST without `Content-Type: application/json`. */
export class UnsupportedMediaTypeError extends RadixError {}
/** A transaction did not confirm in time; `lastEntry` is the node's last view. */
export class ConfirmationTimeout extends RadixError {
  constructor(message, lastEntry = null) {
    super(message);
    this.name = 'ConfirmationTimeout';
    this.lastEntry = lastEntry;
  }
}
/** A watched balance did not grow in time; `lastAccount` is the node's last view. */
export class DepositTimeout extends RadixError {
  constructor(message, lastAccount = null) {
    super(message);
    this.name = 'DepositTimeout';
    this.lastAccount = lastAccount;
  }
}
/** An address is not well formed / checksummed for this network. */
export class AddressFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AddressFormatError';
  }
}

function errorFromResponse(status, payload, headers, rawText) {
  let code = null;
  let message = '';
  if (payload && typeof payload === 'object' && payload.error && typeof payload.error === 'object') {
    code = payload.error.code ?? null;
    message = String(payload.error.message ?? '');
  }
  if (!message) {
    message = (rawText || '').trim().slice(0, 400) || `HTTP ${status} with no error message`;
  }
  const retryAfter = retryAfterOf(headers, payload);
  const detail = {
    status,
    code,
    requestId: header(headers, 'x-request-id'),
    retryAfter,
    headers,
    payload,
  };
  if (status === 400 && code === 'invalid_cursor') return new StaleCursorError(message, detail);
  if (status === 400 && code === 'rejected') return new OperationRejectedError(message, detail);
  if (status === 400) return new BadRequestError(message, detail);
  if (status === 401) return new AuthenticationError(message, detail);
  if (status === 403) return new OperationRejectedError(message, detail);
  if (status === 404) return new NotFoundError(message, detail);
  if (status === 405) return new MethodNotAllowedError(message, detail);
  if (status === 408) return new RequestTimeoutError(message, detail);
  if (status === 413) return new RequestTooLargeError(message, detail);
  if (status === 415) return new UnsupportedMediaTypeError(message, detail);
  if (status === 429) return new RateLimitedError(message, detail);
  if (status >= 500) return new ServerError(message, detail);
  return new RadixError(message, detail);
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) return value;
  }
  return null;
}

function retryAfterOf(headers, payload) {
  const raw = header(headers, 'retry-after');
  if (raw) {
    const parsed = Number.parseInt(String(raw).trim(), 10);
    if (Number.isFinite(parsed)) return Math.max(1, parsed);
  }
  const candidate = payload?.error?.retry_after;
  return typeof candidate === 'number' && Number.isInteger(candidate)
    ? Math.max(1, candidate)
    : null;
}

export function rateLimitOf(headers) {
  const scope = header(headers, 'ratelimit-scope');
  if (scope === null) return null;
  const number = (name) => Number.parseInt(header(headers, name) ?? '0', 10) || 0;
  return {
    scope,
    limit: number('ratelimit-limit'),
    remaining: number('ratelimit-remaining'),
    resetSeconds: number('ratelimit-reset'),
    policy: header(headers, 'ratelimit-policy') ?? '',
  };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function requireInteger(name, value) {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new TypeError(`${name} must be an integer number of atoms, not ${typeof value}`);
  }
}

function pageSizeOf(limit) {
  requireInteger('limit', limit);
  if (limit < 1 || limit > PAGE_MAX) {
    throw new RangeError(`limit must be between 1 and ${PAGE_MAX} (the contract maximum)`);
  }
  return limit;
}

function isLoopback(hostname) {
  let host = String(hostname ?? '').toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (LOOPBACK_HOSTS.has(host)) return true;
  if (/^127\./.test(host)) return true;
  return host === '::1';
}

function decodeBody(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// ---------------------------------------------------------------------------
// Address verification (mirrors radix_testnet/address.py and stealth.py)
// ---------------------------------------------------------------------------

const ADDRESS_VERSION = 1;
const NETWORK_PREFIXES = { testnet: 'gram', devnet: 'grmd', stagenet: 'grms', mainnet: 'grmn' };
const META_PREFIXES = { testnet: 'gramm', devnet: 'grmdm', stagenet: 'grmsm', mainnet: 'grmnm' };
const SEPARATOR = '1';
const PAYLOAD_BYTES = 2048; // 4 polynomials x 128 coefficients x 4 bytes
const META_PAYLOAD_BYTES = 2048 + 512 + 1184; // spend key + tag image + ML-KEM-768 view key
const CHECKSUM_BYTES = 9;
const CHECKSUM_CHARS = 12;
const PLAIN_DOMAIN = 'radix/address/checksum/v1';
const META_DOMAIN = 'radix/meta-address/checksum/v1';

const canonicalChars = (byteLength) => Math.ceil((byteLength * 4) / 3);

/**
 * The exact length of an address of a kind on a network. Every other length is
 * refused: a truncated paste must be an error, not a different valid-looking key.
 */
export function expectedAddressLength(kind, network = 'testnet') {
  if (kind === 'payment') return NETWORK_PREFIXES[network].length + 1 + 1 + canonicalChars(PAYLOAD_BYTES) + CHECKSUM_CHARS;
  if (kind === 'meta') return META_PREFIXES[network].length + 1 + 1 + canonicalChars(META_PAYLOAD_BYTES) + CHECKSUM_CHARS;
  throw new RangeError(`kind must be 'payment' or 'meta', not ${JSON.stringify(kind)}`);
}

/** `"payment"`, `"meta"`, or null -- by prefix only; validates nothing. */
export function addressKind(text) {
  if (typeof text !== 'string') return null;
  for (const prefix of Object.values(META_PREFIXES)) if (text.startsWith(prefix + SEPARATOR)) return 'meta';
  for (const prefix of Object.values(NETWORK_PREFIXES)) if (text.startsWith(prefix + SEPARATOR)) return 'payment';
  return null;
}

const checksumOf = (domain, token, version, payloadText) =>
  createHash('sha256')
    .update(Buffer.concat([
      Buffer.from(domain, 'ascii'),
      Buffer.from([0]),
      Buffer.from(token, 'ascii'),
      Buffer.from([0]),
      Buffer.from([version]),
      Buffer.from(payloadText, 'ascii'),
    ]))
    .digest()
    .subarray(0, CHECKSUM_BYTES)
    .toString('base64url');

/**
 * Verify an address locally: closed network set, exact length, version digit,
 * canonical unpadded base64url payload and the 72-bit SHA-256 checksum.
 *
 * This does not decode the lattice keys -- the SDK deliberately does not depend on
 * the proof implementation -- so "verified" means "not a typo or a truncated
 * paste", not "the key is well formed". The node performs that check on `send`.
 *
 * @param {string} text
 * @param {{network?: string}} [options]
 * @returns {{text: string, kind: 'payment'|'meta', network: string, version: number, payloadBytes: number}}
 */
export function verifyAddress(text, options = {}) {
  const network = options.network ?? 'testnet';
  if (typeof text !== 'string') throw new AddressFormatError(`an address must be a string, not ${typeof text}`);
  if (!text) throw new AddressFormatError('an address must not be empty');
  if (!/^[\x21-\x7e]+$/.test(text)) throw new AddressFormatError('an address must be printable ASCII');

  const kind = addressKind(text);
  if (kind === null) {
    throw new AddressFormatError(
      "not a wallet address: it has no '<network>1' prefix; expected one of " +
        knownPrefixes(),
    );
  }
  const prefixes = kind === 'meta' ? META_PREFIXES : NETWORK_PREFIXES;
  const domain = kind === 'meta' ? META_DOMAIN : PLAIN_DOMAIN;
  const payloadBytes = kind === 'meta' ? META_PAYLOAD_BYTES : PAYLOAD_BYTES;

  const separatorAt = text.indexOf(SEPARATOR);
  const token = text.slice(0, separatorAt);
  const addressNetwork = Object.keys(prefixes).find((name) => prefixes[name] === token);
  if (addressNetwork === undefined) throw new AddressFormatError(`unknown network prefix ${JSON.stringify(token + SEPARATOR)}`);
  if (addressNetwork !== network) {
    throw new AddressFormatError(
      `this is a ${addressNetwork} address; this node is on ${network}. An address from another network cannot receive funds here`,
    );
  }

  const expected = expectedAddressLength(kind, network);
  if (text.length !== expected) {
    throw new AddressFormatError(
      `a ${kind} address of ${network} is exactly ${expected} characters, but this one is ${text.length}. ` +
        'It is not truncated, padded or upgraded silently; a longer or shorter address is a different format or a copy error.',
    );
  }

  const rest = text.slice(separatorAt + 1);
  const versionText = rest.slice(0, 1);
  if (!/^[0-9]$/.test(versionText)) throw new AddressFormatError("an address's version must be one decimal digit");
  const version = Number.parseInt(versionText, 10);
  if (version !== ADDRESS_VERSION) {
    throw new AddressFormatError(`unsupported address version ${version}; this SDK reads version ${ADDRESS_VERSION}`);
  }

  const payloadChars = canonicalChars(payloadBytes);
  const payloadText = rest.slice(1, 1 + payloadChars);
  const supplied = rest.slice(1 + payloadChars);
  const expectedChecksum = checksumOf(domain, token, version, payloadText);
  if (supplied !== expectedChecksum) {
    throw new AddressFormatError(
      'address checksum mismatch: a character was mistyped or the address is corrupted, so it cannot be used. Ask the recipient to send it again',
    );
  }
  if (!/^[A-Za-z0-9_-]+$/.test(payloadText)) {
    throw new AddressFormatError('an address payload is not valid canonical unpadded base64url');
  }
  const blob = Buffer.from(payloadText, 'base64url');
  if (blob.toString('base64url') !== payloadText) {
    throw new AddressFormatError('an address payload is not canonical base64url');
  }
  if (blob.length !== payloadBytes) {
    throw new AddressFormatError(`an address payload must be ${payloadBytes} bytes, not ${blob.length}`);
  }
  return { text, kind, network, version, payloadBytes: blob.length };
}

/** Whether text claims to be a meta-address (prefix test only). */
export const isMetaAddress = (text) => addressKind(text) === 'meta';

function knownPrefixes() {
  return [...Object.values(NETWORK_PREFIXES), ...Object.values(META_PREFIXES)]
    .map((prefix) => JSON.stringify(prefix + SEPARATOR))
    .sort()
    .join(', ');
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/**
 * A synchronous-looking (Promise-based) client for the authenticated `/rpc/v1`
 * contract.
 *
 * @param {string} baseUrl `http://127.0.0.1:8642` or an `https://` deployment origin
 * @param {string|(() => string)|null} [token] bearer token; a function is called per request (rotation)
 * @param {{timeoutMs?: number, maxRetries?: number, allowInsecureCleartext?: boolean,
 *          fetch?: typeof fetch}} [options]
 */
export class RadixClient {
  constructor(baseUrl, token = null, options = {}) {
    const parsed = new URL(String(baseUrl));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new TypeError(`baseUrl must be an http:// or https:// URL, got ${baseUrl}`);
    }
    if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
      throw new TypeError(`baseUrl must be an origin such as https://rpc.example.org, not a path: ${baseUrl}`);
    }
    this.baseUrl = parsed.origin;
    this._token = token;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxRetries = Math.max(0, options.maxRetries ?? MAX_RETRIES);
    this.allowInsecureCleartext = options.allowInsecureCleartext === true;
    this._fetch = options.fetch ?? globalThis.fetch;
    if (typeof this._fetch !== 'function') {
      throw new Error('this SDK needs the global fetch API: Node 18+, a browser, or options.fetch');
    }
    /** The budget the last reply reported, or null. */
    this.lastRateLimit = null;
    /** The last raw reply, for debugging and for fields this SDK does not model. */
    this.lastResponse = null;
    this._loopback = isLoopback(parsed.hostname);
    this._https = parsed.protocol === 'https:';
  }

  /** Build a client from an operator's token file (first non-blank line). */
  static fromTokenFile(tokenFile, baseUrl, options = {}) {
    const token = readFileSync(tokenFile, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0);
    if (!token) throw new Error(`the token file ${JSON.stringify(tokenFile)} contains no token`);
    return new RadixClient(baseUrl, token, options);
  }

  /** Build a client from `RADIX_RPC_TOKEN` (the node's own variable name). */
  static fromEnv(baseUrl, options = {}) {
    const token = globalThis.process?.env?.RADIX_RPC_TOKEN ?? '';
    if (!token) throw new Error('RADIX_RPC_TOKEN is not set (or is empty)');
    return new RadixClient(baseUrl, token, options);
  }

  get token() {
    return typeof this._token === 'function' ? this._token() : this._token;
  }

  _checkTransport() {
    if (!this._https && !this._loopback && !this.allowInsecureCleartext) {
      throw new InsecureTransportError(
        'refusing to send a bearer token over cleartext HTTP to a non-loopback host: use https://, ' +
          'a loopback address, or allowInsecureCleartext: true only on a network you control. ' +
          "The token can spend the node's wallet.",
      );
    }
  }

  _headers(hasBody) {
    const headers = { Accept: 'application/json', 'User-Agent': USER_AGENT };
    const token = this.token;
    if (token) headers.Authorization = `Bearer ${token}`;
    if (hasBody) headers['Content-Type'] = 'application/json';
    return headers;
  }

  /** One raw request, for routes or fields this SDK does not model yet. */
  async request(method, path, { params = null, jsonBody = null } = {}) {
    method = String(method).toUpperCase();
    let url = this.baseUrl + path;
    if (params) {
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(params)) {
        if (value !== null && value !== undefined) query.set(key, String(value));
      }
      const text = query.toString();
      if (text) url += `?${text}`;
    }
    this._checkTransport();
    const body = jsonBody === null || jsonBody === undefined ? undefined : JSON.stringify(jsonBody);
    const headers = this._headers(body !== undefined);

    let attempt = 0;
    for (;;) {
      let response;
      try {
        response = await this._fetch(url, {
          method,
          headers,
          body,
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch (error) {
        if (attempt < this.maxRetries && (method === 'GET' || method === 'HEAD')) {
          attempt += 1;
          await sleep(Math.min(250 * 2 ** (attempt - 1), 2000));
          continue;
        }
        throw new TransportError(`could not reach ${this.baseUrl}: ${error?.cause?.message ?? error?.message ?? error}`, {
          headers: {},
        });
      }

      const rawText = await response.text();
      const payload = decodeBody(rawText);
      const responseHeaders = Object.fromEntries(response.headers.entries());
      const rateLimit = rateLimitOf(responseHeaders);
      this.lastRateLimit = rateLimit;
      const reply = {
        status: response.status,
        body: payload,
        headers: responseHeaders,
        requestId: header(responseHeaders, 'x-request-id'),
        rateLimit,
      };
      this.lastResponse = reply;
      if (response.status === 429) {
        const wait = retryAfterOf(responseHeaders, payload);
        if (attempt < this.maxRetries) {
          attempt += 1;
          await sleep(Math.min(wait ?? 1, 60) * 1000);
          continue;
        }
        throw new RateLimitedError(
          (payload && payload.error && payload.error.message) || `rate limited; retry after ${wait} s`,
          {
            status: 429,
            code: 'rate_limited',
            requestId: reply.requestId,
            retryAfter: wait,
            headers: responseHeaders,
            payload,
          },
        );
      }
      if (response.status >= 400) {
        throw errorFromResponse(response.status, payload, responseHeaders, rawText);
      }
      return reply;
    }
  }

  async descriptor() {
    return (await this.request('GET', '/rpc/v1')).body ?? {};
  }

  async status() {
    return (await this.request('GET', '/rpc/v1/status')).body ?? {};
  }

  async blocks({ limit = null, cursor = null } = {}) {
    return pageOf((await this.request('GET', '/rpc/v1/blocks', { params: pageParams(limit, cursor) })).body, 'blocks');
  }

  async mempool({ limit = null, cursor = null } = {}) {
    return pageOf((await this.request('GET', '/rpc/v1/mempool', { params: pageParams(limit, cursor) })).body, 'mempool');
  }

  async history({ limit = null, cursor = null } = {}) {
    return pageOf((await this.request('GET', '/rpc/v1/history', { params: pageParams(limit, cursor) })).body, 'history');
  }

  async accounts() {
    return (await this.request('GET', '/rpc/v1/accounts')).body?.accounts ?? [];
  }

  async addressbook() {
    return (await this.request('GET', '/rpc/v1/addressbook')).body?.addressbook ?? [];
  }

  async saveContact(name, address) {
    if (typeof name !== 'string' || !name) throw new Error('a contact needs a non-empty name');
    if (typeof address !== 'string' || !address) throw new Error('a contact needs a non-empty address');
    return (await this.request('POST', '/rpc/v1/addressbook', { jsonBody: { name, address } })).body?.addressbook ?? [];
  }

  async settings() {
    return (await this.request('GET', '/rpc/v1/settings')).body?.settings ?? {};
  }

  async updateSettings(values) {
    if (values === null || typeof values !== 'object' || Array.isArray(values)) {
      throw new TypeError('updateSettings expects a plain object of keys to values');
    }
    return (await this.request('POST', '/rpc/v1/settings', { jsonBody: values })).body?.settings ?? {};
  }

  /**
   * `POST /rpc/v1/send`: ask the node to build, **sign** and submit a spend from its
   * wallet. The SDK never signs. Returns the node's reply `{id, fee, amount}` where
   * `id` is the 16-character short id.
   */
  async send(to, amount, fee = 1) {
    verifyAddress(to);
    requireInteger('amount', amount);
    requireInteger('fee', fee);
    if (amount <= 0) throw new RangeError('amount must be positive');
    if (fee < 1) throw new RangeError('fee must be at least 1 atom');
    return (await this.request('POST', '/rpc/v1/send', { jsonBody: { to, amount, fee } })).body ?? {};
  }

  /** `POST /rpc/v1/mine`: operator action; refuses an empty mempool. */
  async mine() {
    return (await this.request('POST', '/rpc/v1/mine', { jsonBody: {} })).body ?? {};
  }

  /** `POST /rpc/v1/tx`: submit a wire transaction built elsewhere (the node verifies, never signs). */
  async submitTransaction(transaction) {
    if (transaction === null || typeof transaction !== 'object') throw new TypeError('submitTransaction expects the wire transaction object');
    return (await this.request('POST', '/rpc/v1/tx', { jsonBody: transaction })).body ?? {};
  }

  async replaceWithTx(transactionId, transaction) {
    requireReference(transactionId);
    if (transaction === null || typeof transaction !== 'object') throw new TypeError('replaceWithTx expects the wire transaction object');
    return (await this.request('POST', '/rpc/v1/replace', { jsonBody: { id: transactionId, tx: transaction } })).body ?? {};
  }

  async replaceSigned(transactionId, { to, amount, fee }) {
    requireReference(transactionId);
    verifyAddress(to);
    requireInteger('amount', amount);
    requireInteger('fee', fee);
    return (
      await this.request('POST', '/rpc/v1/replace', { jsonBody: { id: transactionId, to, amount, fee } })
    ).body ?? {};
  }

  async cancel(transactionId, { fee }) {
    requireReference(transactionId);
    requireInteger('fee', fee);
    return (await this.request('POST', '/rpc/v1/replace', { jsonBody: { id: transactionId, cancel: true, fee } })).body ?? {};
  }

  /** Yield every block, newest first, following cursors. A stale cursor throws StaleCursorError. */
  async *iterBlocks({ pageSize = PAGE_MAX } = {}) {
    pageSizeOf(pageSize);
    let cursor = null;
    for (;;) {
      const page = await this.blocks({ limit: pageSize, cursor });
      yield* page.items;
      if (!page.hasMore) return;
      if (!page.nextCursor) throw new RadixError('the node reported has_more=true but sent no next_cursor');
      cursor = page.nextCursor;
    }
  }

  /** Yield every pending transaction, following cursors. */
  async *iterMempool({ pageSize = PAGE_MAX } = {}) {
    pageSizeOf(pageSize);
    let cursor = null;
    for (;;) {
      const page = await this.mempool({ limit: pageSize, cursor });
      yield* page.items;
      if (!page.hasMore) return;
      if (!page.nextCursor) throw new RadixError('the node reported has_more=true but sent no next_cursor');
      cursor = page.nextCursor;
    }
  }

  /** Yield every history entry, confirmed then pending, following cursors. */
  async *iterHistory({ pageSize = PAGE_MAX } = {}) {
    pageSizeOf(pageSize);
    let cursor = null;
    for (;;) {
      const page = await this.history({ limit: pageSize, cursor });
      yield* page.items;
      if (!page.hasMore) return;
      if (!page.nextCursor) throw new RadixError('the node reported has_more=true but sent no next_cursor');
      cursor = page.nextCursor;
    }
  }
}

function requireReference(value) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error('a transaction id must be the short id, full id, or a unique prefix');
  }
}

function pageParams(limit, cursor) {
  if (limit !== null && limit !== undefined) pageSizeOf(limit);
  if (cursor !== null && cursor !== undefined && typeof cursor !== 'string') {
    throw new TypeError('cursor must be the opaque string from page.next_cursor');
  }
  return { limit: limit ?? null, cursor: cursor ?? null };
}

function pageOf(payload, key) {
  const entries = payload?.[key] ?? [];
  const page = payload?.page ?? {};
  return {
    items: entries,
    limit: page.limit ?? 0,
    count: page.count ?? entries.length,
    hasMore: page.has_more === true,
    nextCursor: page.has_more === true ? page.next_cursor ?? null : null,
    maxLimit: page.max_limit ?? PAGE_MAX,
  };
}

// ---------------------------------------------------------------------------
// Flows: deposit, withdraw, confirm
// ---------------------------------------------------------------------------

/** The account to publish, with its meta-address verified locally. */
export async function receiveAddress(client, accountIndex = 0) {
  const accounts = await client.accounts();
  if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex >= accounts.length) {
    throw new RangeError(`there is no account ${accountIndex}; this node's wallet has ${accounts.length}`);
  }
  verifyAddress(accounts[accountIndex].address);
  return accounts[accountIndex];
}

/** The newest history entry matching a short id, full id, or unique prefix, or null. */
export async function findHistoryEntry(client, reference, { pageSize = PAGE_MAX } = {}) {
  if (reference && typeof reference === 'object' && typeof reference.id === 'string') reference = reference.id;
  requireReference(reference);
  const wanted = reference.trim().toLowerCase();
  const page = await client.history({ limit: pageSize });
  return page.items.find((entry) => entry.id?.toLowerCase() === wanted || entry.txid?.toLowerCase().startsWith(wanted)) ?? null;
}

/**
 * Poll until a transaction is confirmed to `minConfirmations` depth.
 *
 * `autoMine` calls `POST /rpc/v1/mine` while the transaction is pending; it is off
 * by default because mining is the node operator's action, but a local development
 * node does not mine by itself and a quickstart has to be able to finish.
 */
export async function waitForConfirmation(client, transaction, options = {}) {
  const {
    minConfirmations = 1,
    timeoutMs = 120_000,
    intervalMs = 1000,
    autoMine = false,
    mineIntervalMs = 1000,
  } = options;
  const deadline = Date.now() + timeoutMs;
  let lastEntry = null;
  let lastMine = 0;
  for (;;) {
    const entry = await findHistoryEntry(client, transaction);
    if (entry) {
      lastEntry = entry;
      if (entry.status === 'confirmed' && (entry.confirmations ?? 0) >= minConfirmations) return entry;
    }
    if (autoMine && Date.now() - lastMine >= mineIntervalMs) {
      lastMine = Date.now();
      try {
        await client.mine();
      } catch (error) {
        if (error instanceof OperationRejectedError && String(error.message).includes('nothing to mine')) {
          // Nothing pending; keep waiting for a block from somewhere else.
        } else {
          throw error;
        }
      }
    }
    if (Date.now() >= deadline) {
      const state = lastEntry === null ? 'not seen' : `${lastEntry.status} with ${lastEntry.confirmations ?? 0} confirmation(s)`;
      throw new ConfirmationTimeout(
        `transaction ${typeof transaction === 'string' ? transaction : transaction.id} was not confirmed to ` +
          `${minConfirmations} confirmation(s) within ${timeoutMs / 1000}s; the node's last view: ${state}`,
        lastEntry,
      );
    }
    await sleep(Math.min(intervalMs, Math.max(0, deadline - Date.now())));
  }
}

/** The withdrawal flow: verify, ask the node to sign/submit, wait for a block. */
export async function sendAndConfirm(client, to, amount, fee = 1, options = {}) {
  verifyAddress(to);
  const sent = await client.send(to, amount, fee);
  const confirmed = await waitForConfirmation(client, sent, options);
  return { sent, confirmed, txid: confirmed.txid, amount: sent.amount };
}

/**
 * Watch an account until its balance grows by `minimumAtoms`.
 *
 * This is a balance watch, not an address scan: the chain does not expose which
 * address an output belongs to, and the node's wallet is what knows which
 * one-time notes are its own. `sinceBalance` defaults to the balance at the first
 * poll, so a deposit that arrived before the watch is not counted again; pass `0`
 * to mean "wait until the balance is at least minimumAtoms".
 */
export async function waitForDeposit(client, accountIndex = 0, options = {}) {
  const {
    minimumAtoms = 1,
    sinceBalance = null,
    timeoutMs = 300_000,
    intervalMs = 2000,
    onPoll = null,
  } = options;
  const deadline = Date.now() + timeoutMs;
  let baseline = sinceBalance;
  let lastAccount = null;
  for (;;) {
    const accounts = await client.accounts();
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex >= accounts.length) {
      throw new RangeError(`there is no account ${accountIndex}; this node's wallet has ${accounts.length}`);
    }
    const account = accounts[accountIndex];
    lastAccount = account;
    if (baseline === null) baseline = account.balance;
    if (onPoll) onPoll(account);
    if (account.balance - baseline >= minimumAtoms) {
      verifyAddress(account.address);
      return { account, initialBalance: baseline, balance: account.balance, received: account.balance - baseline };
    }
    if (Date.now() >= deadline) {
      throw new DepositTimeout(
        `account ${accountIndex} did not receive ${minimumAtoms} atom(s) within ${timeoutMs / 1000}s; ` +
          `its balance is ${account.balance} atom(s) over ${account.notes} note(s)`,
        lastAccount,
      );
    }
    await sleep(Math.min(intervalMs, Math.max(0, deadline - Date.now())));
  }
}

/** Verify a payment target locally (both address formats the node accepts). */
export const verifyRecipient = verifyAddress;

export default RadixClient;
