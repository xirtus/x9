/**
 * Hybrid addressing (`xp://`, `sex://`, `live://`, `hash://`, `cap://`) and
 * attenuated capability tokens (`CapToken`) matching `crates/sxp-cap/src/lib.rs`.
 */

import { bytesToHex, hexToBytes } from './blake3';
import { utf8Decode, utf8Encode } from './wire';

export const MAX_PREFIX_LEN = 64;
export const CAP_TOKEN_LEN = 208; // 32 + 32 + 2 + 1 + 1 + 4 + 8 + 64 + 64

export const Rights = {
  NONE: 0x0000,
  READ: 1 << 0,
  WRITE: 1 << 1,
  STREAM: 1 << 2,
  EXEC: 1 << 3,
  DELEGATE: 1 << 4,
  ALL: 0x001f,
} as const;

export const RIGHTS_LIST = [
  { bit: Rights.READ, label: 'READ' },
  { bit: Rights.WRITE, label: 'WRITE' },
  { bit: Rights.STREAM, label: 'STREAM' },
  { bit: Rights.EXEC, label: 'EXEC' },
  { bit: Rights.DELEGATE, label: 'DELEGATE' },
] as const;

export function rightsContain(held: number, required: number): boolean {
  return (held & required) === required;
}

export function formatRights(mask: number): string[] {
  return RIGHTS_LIST.filter((r) => (mask & r.bit) !== 0).map((r) => r.label);
}

export type CapErrorCode =
  | 'PrefixTooLong'
  | 'InvalidPrefix'
  | 'CannotDelegate'
  | 'RightsEscalation'
  | 'PathEscape'
  | 'ExpiryEscalation'
  | 'Expired'
  | 'PkuMismatch'
  | 'PermissionDenied';

export class CapError extends Error {
  constructor(public readonly code: CapErrorCode, message?: string) {
    super(message ?? code);
    this.name = 'CapError';
  }
}

export interface CapToken {
  issuer: Uint8Array; // 32 bytes
  subject: Uint8Array; // 32 bytes
  rights: number; // u16 bitmask
  pkuDomain: number; // u32
  expiresAt: bigint; // u64 unix seconds (0 = session-scoped)
  pathPrefix: string; // max 64 UTF-8 bytes, starts with '/'
  signature: Uint8Array; // 64 bytes Ed25519
}

export function pathWithinPrefix(path: string, prefix: string): boolean {
  if (!path.startsWith('/') || !prefix.startsWith('/')) {
    return false;
  }
  for (const seg of path.split('/')) {
    if (seg === '..') return false;
  }
  if (prefix === '/') return true;
  const cleanPrefix = prefix.replace(/\/+$/, '');
  if (path === cleanPrefix) return true;
  return path.startsWith(cleanPrefix) && path[cleanPrefix.length] === '/';
}

export function mintCapToken(params: {
  issuer: Uint8Array;
  subject: Uint8Array;
  rights: number;
  pkuDomain: number;
  expiresAt: bigint;
  pathPrefix: string;
  signature?: Uint8Array;
}): CapToken {
  const prefixBytes = utf8Encode(params.pathPrefix);
  if (prefixBytes.byteLength === 0 || prefixBytes[0] !== 0x2f /* '/' */) {
    throw new CapError('InvalidPrefix', 'Path prefix must start with "/"');
  }
  if (prefixBytes.byteLength > MAX_PREFIX_LEN) {
    throw new CapError('PrefixTooLong', `Prefix exceeds ${MAX_PREFIX_LEN} bytes`);
  }

  // Deterministic placeholder signature if not provided by Factotum
  const sig = params.signature ?? new Uint8Array(64);
  if (!params.signature) {
    for (let i = 0; i < 64; i++) {
      sig[i] = (params.issuer[i % 32] ^ (params.rights & 0xff) ^ (params.pkuDomain + i * 17)) & 0xff;
    }
  }

  return {
    issuer: params.issuer.slice(0, 32),
    subject: params.subject.slice(0, 32),
    rights: params.rights & Rights.ALL,
    pkuDomain: params.pkuDomain >>> 0,
    expiresAt: params.expiresAt,
    pathPrefix: params.pathPrefix,
    signature: sig.slice(0, 64),
  };
}

/**
 * Derive a strictly attenuated child capability token (monotonic narrowing).
 * Mirrors Rust `CapToken::attenuate`.
 */
export function attenuateCapToken(
  parent: CapToken,
  params: {
    newSubject?: Uint8Array;
    newRights: number;
    newExpiresAt: bigint;
    newPrefix: string;
  },
): CapToken {
  if (!rightsContain(parent.rights, Rights.DELEGATE)) {
    throw new CapError('CannotDelegate', 'Parent token lacks DELEGATE right');
  }
  if (!rightsContain(parent.rights, params.newRights)) {
    throw new CapError('RightsEscalation', 'Cannot grant rights absent from parent token');
  }
  if (!pathWithinPrefix(params.newPrefix, parent.pathPrefix)) {
    throw new CapError(
      'PathEscape',
      `Path "${params.newPrefix}" escapes parent prefix "${parent.pathPrefix}"`,
    );
  }
  if (
    parent.expiresAt !== 0n &&
    (params.newExpiresAt === 0n || params.newExpiresAt > parent.expiresAt)
  ) {
    throw new CapError('ExpiryEscalation', 'Child expiry cannot outlive parent expiry');
  }
  return mintCapToken({
    issuer: parent.issuer,
    subject: params.newSubject ?? parent.subject,
    rights: params.newRights,
    pkuDomain: parent.pkuDomain,
    expiresAt: params.newExpiresAt,
    pathPrefix: params.newPrefix,
  });
}

/**
 * Authorize access to `path` with `required` rights in `pkuDomain` at `nowSecs`.
 * Mirrors Rust `CapToken::authorize`.
 */
export function authorizeCapToken(
  token: CapToken,
  path: string,
  required: number,
  pkuDomain: number,
  nowSecs: bigint = BigInt(Math.floor(Date.now() / 1000)),
): void {
  if (token.expiresAt !== 0n && nowSecs > token.expiresAt) {
    throw new CapError('Expired', 'Capability token has expired');
  }
  if (token.pkuDomain !== 0 && token.pkuDomain !== pkuDomain) {
    throw new CapError(
      'PkuMismatch',
      `PKU domain mismatch: token bound to D${token.pkuDomain}, request in D${pkuDomain}`,
    );
  }
  if (!rightsContain(token.rights, required)) {
    throw new CapError(
      'PermissionDenied',
      `Missing required rights: ${formatRights(required).join(' | ')}`,
    );
  }
  if (!pathWithinPrefix(path, token.pathPrefix)) {
    throw new CapError(
      'PathEscape',
      `Path "${path}" is outside capability prefix "${token.pathPrefix}"`,
    );
  }
}

/** Serialize CapToken to exact 208-byte `#[repr(C)]` layout. */
export function encodeCapToken(token: CapToken): Uint8Array {
  const out = new Uint8Array(CAP_TOKEN_LEN);
  const view = new DataView(out.buffer);
  out.set(token.issuer.subarray(0, 32), 0);
  out.set(token.subject.subarray(0, 32), 32);
  view.setUint16(64, token.rights, true);
  const prefixBytes = utf8Encode(token.pathPrefix);
  const len = Math.min(prefixBytes.byteLength, MAX_PREFIX_LEN);
  view.setUint8(66, len);
  view.setUint8(67, 0);
  view.setUint32(68, token.pkuDomain, true);
  view.setBigUint64(72, token.expiresAt, true);
  out.set(prefixBytes.subarray(0, len), 80);
  out.set(token.signature.subarray(0, 64), 144);
  return out;
}

export function decodeCapToken(buf: Uint8Array): CapToken {
  if (buf.byteLength < CAP_TOKEN_LEN) {
    throw new Error(`CapToken buffer too small: ${buf.byteLength} < ${CAP_TOKEN_LEN}`);
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const issuer = buf.slice(0, 32);
  const subject = buf.slice(32, 64);
  const rights = view.getUint16(64, true);
  const prefixLen = Math.min(view.getUint8(66), MAX_PREFIX_LEN);
  const pkuDomain = view.getUint32(68, true);
  const expiresAt = view.getBigUint64(72, true);
  const pathPrefix = utf8Decode(buf.subarray(80, 80 + prefixLen)) || '/';
  const signature = buf.slice(144, 208);
  return { issuer, subject, rights, pkuDomain, expiresAt, pathPrefix, signature };
}

export function capTokenToUri(token: CapToken): string {
  const raw = encodeCapToken(token);
  let bin = '';
  for (let i = 0; i < raw.byteLength; i++) bin += String.fromCharCode(raw[i]);
  const b64 = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const shortIssuer = bytesToHex(token.issuer.subarray(0, 8));
  return `cap://ed25519:${shortIssuer}/${b64}`;
}

export function capTokenFromBase64Url(tokenB64: string): CapToken | null {
  try {
    const padded = tokenB64.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (padded.length % 4)) % 4;
    const bin = atob(padded + '='.repeat(padLen));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (bytes.byteLength < CAP_TOKEN_LEN) return null;
    return decodeCapToken(bytes);
  } catch {
    return null;
  }
}

export type ParsedSxpUri =
  | { scheme: 'hash'; digestHex: string; digest: Uint8Array }
  | { scheme: 'live'; node: string; path: string }
  | { scheme: 'cap'; authority: string; token: string }
  | { scheme: 'xp'; node: string; path: string };

export function parseSxpUri(input: string): ParsedSxpUri | { error: string } {
  const trimmed = input.trim();
  const sep = trimmed.indexOf('://');
  if (sep === -1) return { error: 'Missing URI scheme (use xp://, live://, hash://, or cap://)' };

  const scheme = trimmed.slice(0, sep);
  const rest = trimmed.slice(sep + 3);

  switch (scheme) {
    case 'hash': {
      if (!rest.startsWith('blake3:')) {
        return { error: 'Hash URI must start with hash://blake3:<64-hex>' };
      }
      const hex = rest.slice('blake3:'.length);
      if (hex.length !== 64) {
        return { error: 'BLAKE3 digest must be 64 hex characters' };
      }
      const bytes = hexToBytes(hex);
      if (!bytes) return { error: 'Invalid hex characters in BLAKE3 digest' };
      return { scheme: 'hash', digestHex: hex.toLowerCase(), digest: bytes };
    }
    case 'live': {
      if (!rest) return { error: 'Missing node authority' };
      const slash = rest.indexOf('/');
      const node = slash === -1 ? rest : rest.slice(0, slash);
      const path = slash === -1 ? '/' : rest.slice(slash);
      if (!node) return { error: 'Empty node authority' };
      return { scheme: 'live', node, path };
    }
    case 'xp':
    case 'x9':
    case 'x':
    case 'sex': {
      if (!rest) return { error: 'Missing node authority' };
      const slash = rest.indexOf('/');
      const node = slash === -1 ? rest : rest.slice(0, slash);
      const path = slash === -1 ? '/' : rest.slice(slash);
      if (!node) return { error: 'Empty node authority' };
      return { scheme: 'xp', node, path };
    }
    case 'cap': {
      const slash = rest.indexOf('/');
      if (slash === -1) return { error: 'Cap URI must be cap://<authority>/<token>' };
      const authority = rest.slice(0, slash);
      const token = rest.slice(slash + 1);
      if (!authority || !token) return { error: 'Empty authority or token in cap:// URI' };
      return { scheme: 'cap', authority, token };
    }
    default:
      return { error: `Unknown scheme "${scheme}://"` };
  }
}
