/**
 * Declarative binary semantic UI tree ("Gopher 2.0") encoder & decoder.
 * Byte-for-byte compatible with `crates/sxp-ui/src/lib.rs`.
 */

import { utf8Decode, utf8Encode } from './wire';

/** Magic bytes "SXUI" in little-endian (0x4955_5853). */
export const UI_MAGIC = 0x49555853;
export const UI_VERSION = 1;
export const UI_HEADER_LEN = 16;
export const UI_NODE_LEN = 32;
export const NO_NODE = 0xffff;

export const enum UiKind {
  StackV = 0x01,
  StackH = 0x02,
  Grid = 0x03,
  Text = 0x04,
  Metric = 0x05,
  Button = 0x06,
  Input = 0x07,
  Canvas3D = 0x08,
  StreamView = 0x09,
  Link = 0x0a,
  List = 0x0b,
  /** Raster/vector image (`binding = hash://blake3:...` or `live://...`). */
  Image = 0x0c,
  /** Video stream or content-addressed clip (`binding = hash://blake3:...` or `live://...`). */
  Video = 0x0d,
  /** Audio stream or content-addressed track (`binding = hash://blake3:...` or `live://...`). */
  Audio = 0x0e,
  /** Collaborative CRDT rich-text document (`binding = live://.../doc/ops`). */
  RichText = 0x0f,
  /** Hierarchical drive/file explorer (`binding = live://.../drive`). */
  FileTree = 0x10,
  /** Tier-2 capability-sandboxed Wasm app component (`binding = hash://blake3:...`). */
  WasmApp = 0x11,
  /** Live collaborator presence bar (`binding = live://.../presence`). */
  PresenceBar = 0x12,
}

export const UI_KIND_NAMES: Record<number, string> = {
  [UiKind.StackV]: 'StackV',
  [UiKind.StackH]: 'StackH',
  [UiKind.Grid]: 'Grid',
  [UiKind.Text]: 'Text',
  [UiKind.Metric]: 'Metric',
  [UiKind.Button]: 'Button',
  [UiKind.Input]: 'Input',
  [UiKind.Canvas3D]: 'Canvas3D',
  [UiKind.StreamView]: 'StreamView',
  [UiKind.Link]: 'Link',
  [UiKind.List]: 'List',
  [UiKind.Image]: 'Image',
  [UiKind.Video]: 'Video',
  [UiKind.Audio]: 'Audio',
  [UiKind.RichText]: 'RichText',
  [UiKind.FileTree]: 'FileTree',
  [UiKind.WasmApp]: 'WasmApp',
  [UiKind.PresenceBar]: 'PresenceBar',
};

export const UiStyle = {
  NONE: 0x00,
  FILL: 0x01,
  SCROLL: 0x02,
  BORDER: 0x04,
  MONO: 0x08,
  ACCENT: 0x10,
} as const;

export interface UiTreeHeader {
  magic: number;
  version: number;
  reserved: number;
  rootIndex: number;
  nodeCount: number;
  stringTableLen: number;
}

export interface UiNodeRecord {
  index: number;
  kind: UiKind;
  flags: number;
  parent: number;
  firstChild: number;
  nextSibling: number;
  labelOff: number;
  labelLen: number;
  bindingOff: number;
  bindingLen: number;
  actionId: number;
  reserved: number;
  label: string;
  binding: string;
}

export interface DecodedUiTree {
  header: UiTreeHeader;
  nodes: UiNodeRecord[];
  byteLength: number;
  rawBytes: Uint8Array;
}

export class UiError extends Error {
  constructor(
    public readonly code:
      | 'BufferTooSmall'
      | 'BadMagic'
      | 'UnsupportedVersion'
      | 'InvalidNodeKind'
      | 'OutOfBoundsString',
    message?: string,
  ) {
    super(message ?? code);
    this.name = 'UiError';
  }
}

/**
 * Exact binary decoder mirroring Rust `UiTreeView::parse`.
 */
export function parseUiTree(buf: Uint8Array): DecodedUiTree {
  if (buf.byteLength < UI_HEADER_LEN) {
    throw new UiError('BufferTooSmall');
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const magic = view.getUint32(0, true);
  if (magic !== UI_MAGIC) {
    throw new UiError('BadMagic', `Expected SXUI (0x${UI_MAGIC.toString(16)}), got 0x${magic.toString(16)}`);
  }
  const version = view.getUint8(4);
  if (version !== UI_VERSION) {
    throw new UiError('UnsupportedVersion', `Unsupported SXUI version ${version}`);
  }
  const reserved = view.getUint8(5);
  const rootIndex = view.getUint16(6, true);
  const nodeCount = view.getUint32(8, true);
  const stringTableLen = view.getUint32(12, true);

  const nodesSize = nodeCount * UI_NODE_LEN;
  const stringsStart = UI_HEADER_LEN + nodesSize;
  const stringsEnd = stringsStart + stringTableLen;

  if (buf.byteLength < stringsEnd) {
    throw new UiError('BufferTooSmall', `Expected ${stringsEnd}B, got ${buf.byteLength}B`);
  }

  const stringTable = buf.subarray(stringsStart, stringsEnd);
  const nodes: UiNodeRecord[] = [];

  const sliceStr = (off: number, len: number): string => {
    if (off + len > stringTable.byteLength) {
      throw new UiError('OutOfBoundsString', `String slice ${off}..${off + len} out of bounds`);
    }
    if (len === 0) return '';
    return utf8Decode(stringTable.subarray(off, off + len));
  };

  for (let i = 0; i < nodeCount; i++) {
    const base = UI_HEADER_LEN + i * UI_NODE_LEN;
    const kind = view.getUint8(base);
    if (!(kind in UI_KIND_NAMES)) {
      throw new UiError('InvalidNodeKind', `Invalid UiKind 0x${kind.toString(16)}`);
    }
    const flags = view.getUint8(base + 1);
    const parent = view.getUint16(base + 2, true);
    const firstChild = view.getUint16(base + 4, true);
    const nextSibling = view.getUint16(base + 6, true);
    const labelOff = view.getUint32(base + 8, true);
    const labelLen = view.getUint32(base + 12, true);
    const bindingOff = view.getUint32(base + 16, true);
    const bindingLen = view.getUint32(base + 20, true);
    const actionId = view.getUint32(base + 24, true);
    const nodeReserved = view.getUint32(base + 28, true);

    nodes.push({
      index: i,
      kind: kind as UiKind,
      flags,
      parent,
      firstChild,
      nextSibling,
      labelOff,
      labelLen,
      bindingOff,
      bindingLen,
      actionId,
      reserved: nodeReserved,
      label: sliceStr(labelOff, labelLen),
      binding: sliceStr(bindingOff, bindingLen),
    });
  }

  return {
    header: {
      magic,
      version,
      reserved,
      rootIndex,
      nodeCount,
      stringTableLen,
    },
    nodes,
    byteLength: stringsEnd,
    rawBytes: buf.subarray(0, stringsEnd),
  };
}

/** Collect direct child indices of `nodeIndex` in flat index-linked order. */
export function getChildren(tree: DecodedUiTree, nodeIndex: number): UiNodeRecord[] {
  const node = tree.nodes[nodeIndex];
  if (!node || node.firstChild === NO_NODE) return [];
  const children: UiNodeRecord[] = [];
  let cur = node.firstChild;
  const guard = new Set<number>();
  while (cur !== NO_NODE && cur < tree.nodes.length && !guard.has(cur)) {
    guard.add(cur);
    const child = tree.nodes[cur];
    children.push(child);
    cur = child.nextSibling;
  }
  return children;
}

/**
 * Binary SXUI builder mirroring Rust `UiBuilder`.
 * Used by the Local Loopback SXP Simulator to produce genuine binary `/ui/index` payloads.
 */
export class UiBuilder {
  private readonly nodes: Array<{
    kind: UiKind;
    flags: number;
    parent: number;
    firstChild: number;
    nextSibling: number;
    labelOff: number;
    labelLen: number;
    bindingOff: number;
    bindingLen: number;
    actionId: number;
  }> = [];

  private readonly stringChunks: Uint8Array[] = [];
  private stringLen = 0;

  private intern(str: string): [number, number] {
    if (!str) return [0, 0];
    const bytes = utf8Encode(str);
    const off = this.stringLen;
    this.stringChunks.push(bytes);
    this.stringLen += bytes.byteLength;
    return [off, bytes.byteLength];
  }

  add(
    parent: number,
    kind: UiKind,
    flags: number,
    label: string,
    binding = '',
    actionId = 0,
  ): number {
    const idx = this.nodes.length;
    const [labelOff, labelLen] = this.intern(label);
    const [bindingOff, bindingLen] = this.intern(binding);

    this.nodes.push({
      kind,
      flags,
      parent,
      firstChild: NO_NODE,
      nextSibling: NO_NODE,
      labelOff,
      labelLen,
      bindingOff,
      bindingLen,
      actionId,
    });

    if (parent !== NO_NODE) {
      const p = this.nodes[parent];
      if (p.firstChild === NO_NODE) {
        p.firstChild = idx;
      } else {
        let cur = p.firstChild;
        while (this.nodes[cur].nextSibling !== NO_NODE) {
          cur = this.nodes[cur].nextSibling;
        }
        this.nodes[cur].nextSibling = idx;
      }
    }
    return idx;
  }

  encode(): Uint8Array {
    const total = UI_HEADER_LEN + this.nodes.length * UI_NODE_LEN + this.stringLen;
    const out = new Uint8Array(total);
    const view = new DataView(out.buffer);

    // Header
    view.setUint32(0, UI_MAGIC, true);
    view.setUint8(4, UI_VERSION);
    view.setUint8(5, 0);
    view.setUint16(6, 0, true); // root_index = 0
    view.setUint32(8, this.nodes.length, true);
    view.setUint32(12, this.stringLen, true);

    // Nodes
    let offset = UI_HEADER_LEN;
    for (const n of this.nodes) {
      view.setUint8(offset, n.kind);
      view.setUint8(offset + 1, n.flags);
      view.setUint16(offset + 2, n.parent, true);
      view.setUint16(offset + 4, n.firstChild, true);
      view.setUint16(offset + 6, n.nextSibling, true);
      view.setUint32(offset + 8, n.labelOff, true);
      view.setUint32(offset + 12, n.labelLen, true);
      view.setUint32(offset + 16, n.bindingOff, true);
      view.setUint32(offset + 20, n.bindingLen, true);
      view.setUint32(offset + 24, n.actionId, true);
      view.setUint32(offset + 28, 0, true);
      offset += UI_NODE_LEN;
    }

    // String arena
    for (const chunk of this.stringChunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }

    return out;
  }
}
