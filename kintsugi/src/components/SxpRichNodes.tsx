import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  AudioLines,
  Box,
  Check,
  Copy,
  FileCode2,
  FileImage,
  FileText,
  Film,
  Folder,
  Hash,
  Pause,
  Play,
  Send,
  Share2,
  ShieldCheck,
  Sparkles,
  Users,
  Volume2,
  Zap,
} from 'lucide-react';
import { blake3Hex } from '../sxp/blake3';
import { authorizeCapToken, Rights } from '../sxp/cap';
import { liveUriToNamespacePath, SxpClient } from '../sxp/client';
import { UiKind, UiNodeRecord } from '../sxp/ui';
import { loadVerifiedWasmModule, WasmAppletExports } from '../sxp/wasmRuntime';
import { Status, statusName, utf8Decode, utf8Encode } from '../sxp/wire';

const PRESENCE_PALETTE = ['#2d7aff', '#00c2a8', '#9b5de5', '#f59e0b', '#ff453a'];

interface PresencePeer {
  name: string;
  color: string;
  status: string;
  node?: string;
}

function parsePresencePayload(raw: string | undefined): PresencePeer[] {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  try {
    const parsed = JSON.parse(trimmed);
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.peers) ? parsed.peers : [];
    if (list.length > 0) {
      return list.map((item: Record<string, unknown>, idx: number) => ({
        name: String(item.name ?? item.peer ?? item.id ?? `peer-${idx + 1}`),
        color: String(item.color ?? PRESENCE_PALETTE[idx % PRESENCE_PALETTE.length]),
        status: String(item.status ?? item.cursor ?? item.activity ?? 'online'),
        node: item.node ? String(item.node) : undefined,
      }));
    }
  } catch {
    // Fallback to line-delimited text
  }

  return trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line, idx) => {
      const parts = line.split(/[|·\t]+/).map((p) => p.trim());
      if (parts.length >= 3) {
        return {
          name: parts[0],
          color: parts[1].startsWith('#') ? parts[1] : PRESENCE_PALETTE[idx % PRESENCE_PALETTE.length],
          status: parts[2],
        };
      }
      if (parts.length === 2) {
        return { name: parts[0], color: PRESENCE_PALETTE[idx % PRESENCE_PALETTE.length], status: parts[1] };
      }
      const match = line.match(/^([^\s(]+)\s*\(([^)]+)\)/);
      if (match) {
        return { name: match[1], color: PRESENCE_PALETTE[idx % PRESENCE_PALETTE.length], status: match[2] };
      }
      return { name: line, color: PRESENCE_PALETTE[idx % PRESENCE_PALETTE.length], status: 'online' };
    });
}

export const PresenceBarNode: React.FC<{
  node: UiNodeRecord;
  rawValue?: string;
}> = ({ node, rawValue }) => {
  const peers = useMemo(() => parsePresencePayload(rawValue), [rawValue]);

  return (
    <div className="presence-bar">
      <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
        <Users size={15} style={{ color: 'var(--accent-blue)' }} />
        <span style={{ fontWeight: 600, fontSize: 13.5 }}>{node.label || 'Active Collaborators'}</span>
        <span className="badge badge-green">{peers.length} online</span>
      </div>

      <div className="presence-avatars">
        {peers.length === 0 ? (
          <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>Waiting for presence…</span>
        ) : (
          peers.map((peer, idx) => (
            <div key={`${peer.name}-${idx}`} className="presence-chip">
              <span className="presence-avatar" style={{ background: peer.color }}>
                {peer.name.slice(0, 1).toUpperCase()}
              </span>
              <span style={{ fontWeight: 500, color: 'var(--text-primary)' }}>{peer.name}</span>
              <span style={{ color: 'var(--text-tertiary)', fontSize: 11.5 }}>{peer.status}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

function deriveOpsPath(binding: string, activeNode: string): string {
  if (!binding) return '/docs/manifesto/ops';
  const nsPath = binding.startsWith('live://')
    ? liveUriToNamespacePath(binding)
    : binding.startsWith('/')
      ? binding
      : `/${binding}`;

  let opsPath = nsPath;
  if (opsPath.endsWith('/text')) {
    opsPath = opsPath.replace(/\/text$/, '/ops');
  } else if (!opsPath.endsWith('/ops')) {
    opsPath = `${opsPath.replace(/\/+$/, '')}/ops`;
  }

  if (activeNode !== 'local' && activeNode !== 'xirtus.dev' && !opsPath.startsWith('/net/')) {
    return `/net/${activeNode}${opsPath}`;
  }
  return opsPath;
}

export const RichTextNode: React.FC<{
  node: UiNodeRecord;
  client: SxpClient;
  activeNode: string;
  liveText?: string;
  onNavigateUri: (uri: string) => void;
  onNotify: (msg: string) => void;
}> = ({ node, client, activeNode, liveText, onNavigateUri, onNotify }) => {
  const [text, setText] = useState<string>(liveText ?? '');
  const [syncState, setSyncState] = useState<'synced' | 'writing' | 'error'>('synced');
  const [lastOpBytes, setLastOpBytes] = useState<number>(0);
  const [copiedHash, setCopiedHash] = useState(false);
  const dirtyRef = useRef(false);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const opsPath = useMemo(() => deriveOpsPath(node.binding, activeNode), [node.binding, activeNode]);

  useEffect(() => {
    if (liveText !== undefined && !dirtyRef.current) {
      setText(liveText);
    }
  }, [liveText]);

  useEffect(() => {
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, []);

  const snapshotHash = useMemo(() => blake3Hex(utf8Encode(text)), [text]);
  const lineCount = useMemo(() => (text ? text.split('\n').length : 0), [text]);
  const wordCount = useMemo(() => (text.trim() ? text.trim().split(/\s+/).length : 0), [text]);

  const flushWrite = async (nextValue: string, notifyUser = false) => {
    setSyncState('writing');
    const res = await client.writePath(opsPath, nextValue);
    if (res.status === Status.Ok) {
      setLastOpBytes(res.written || utf8Encode(nextValue).byteLength);
      setSyncState('synced');
      dirtyRef.current = false;
      if (notifyUser) {
        onNotify(`Synced CRDT to ${opsPath}`);
      }
    } else {
      setSyncState('error');
      onNotify(`Write rejected: ${statusName(res.status)}`);
    }
  };

  const handleChange = (nextValue: string) => {
    setText(nextValue);
    dirtyRef.current = true;
    setSyncState('writing');
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      void flushWrite(nextValue, false);
    }, 220);
  };

  const handlePinSnapshot = () => {
    const meta = client.pinLocalBlob(
      `${(node.label || 'document').toLowerCase().replace(/[^a-z0-9]+/g, '-')}.md`,
      utf8Encode(text),
      'text/markdown',
    );
    onNotify(`Pinned BLAKE3 snapshot (${meta.digestHex.slice(0, 12)}…)`);
    onNavigateUri(`hash://blake3:${meta.digestHex}`);
  };

  const handleCopyHash = () => {
    const uri = `hash://blake3:${snapshotHash}`;
    void navigator.clipboard?.writeText(uri);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1400);
    onNotify('Copied BLAKE3 snapshot URI');
  };

  return (
    <div className="richtext-card">
      <div className="richtext-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap' }}>
          <FileText size={16} style={{ color: 'var(--accent-blue)' }} />
          <span style={{ fontWeight: 600, fontSize: 14 }}>{node.label || 'Collaborative Document'}</span>
          <span
            className={`badge ${
              syncState === 'synced' ? 'badge-green' : syncState === 'writing' ? 'badge-amber' : 'badge-rose'
            }`}
          >
            {syncState === 'synced'
              ? `Synced${lastOpBytes ? ` · ${lastOpBytes}B` : ''}`
              : syncState === 'writing'
                ? 'Syncing…'
                : 'Rejected'}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="pill-btn pill-btn-sm mono"
            onClick={handleCopyHash}
            title={`Copy hash://blake3:${snapshotHash}`}
          >
            <Hash size={11} />
            <span>{snapshotHash.slice(0, 12)}…</span>
            {copiedHash ? <Check size={11} /> : <Copy size={11} />}
          </button>
          <button
            type="button"
            className="pill-btn pill-btn-sm"
            onClick={() => void flushWrite(text, true)}
          >
            <Send size={11} />
            <span>Sync</span>
          </button>
          <button
            type="button"
            className="pill-btn pill-btn-sm pill-btn-primary"
            onClick={handlePinSnapshot}
          >
            <Sparkles size={11} />
            <span>Pin Snapshot</span>
          </button>
        </div>
      </div>

      <textarea
        className="richtext-editor"
        value={text}
        onChange={(e) => handleChange(e.target.value)}
        placeholder="Begin writing — changes stream directly over SXP9…"
        spellCheck={false}
      />

      <div className="richtext-footer">
        <span className="mono">{opsPath}</span>
        <span className="tabular">
          {lineCount} lines · {wordCount} words · {utf8Encode(text).byteLength} B
        </span>
      </div>
    </div>
  );
};

interface DriveEntry {
  path: string;
  name: string;
  size: number;
  hash: string;
  mime?: string;
  peers?: string[];
  isDir?: boolean;
}

function formatBytes(size: number): string {
  if (!Number.isFinite(size) || size < 0) return '—';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MiB`;
}

function parseFileTreePayload(raw: string | undefined): DriveEntry[] {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  try {
    const parsed = JSON.parse(trimmed);
    const arr = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.files)
        ? parsed.files
        : Array.isArray(parsed?.entries)
          ? parsed.entries
          : [];
    if (arr.length > 0) {
      return arr.map((item: Record<string, unknown>, idx: number) => {
        const path = String(item.path ?? item.name ?? `/drive/file-${idx + 1}`);
        const name = String(item.name ?? path.split('/').filter(Boolean).pop() ?? path);
        const rawHash = String(item.hash ?? item.digest ?? item.blake3 ?? '');
        const hash = rawHash
          ? rawHash.startsWith('hash://')
            ? rawHash
            : `hash://blake3:${rawHash}`
          : '';
        return {
          path,
          name,
          size: Number(item.size ?? item.bytes ?? 0),
          hash,
          mime: item.mime ? String(item.mime) : undefined,
          peers: Array.isArray(item.peers) ? item.peers.map(String) : undefined,
          isDir: Boolean(item.isDir ?? item.type === 'dir'),
        };
      });
    }
  } catch {
    // Fallback to line-delimited manifest
  }

  return trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const hashMatch = line.match(/hash:\/\/blake3:[0-9a-fA-F]{64}/);
      const sizeMatch = line.match(/(\d+)\s*B\b/);
      const tokens = line.split(/\s+/);
      const lastTok = tokens[tokens.length - 1] ?? 'file';
      const path = lastTok.startsWith('/') ? lastTok : `/drive/${lastTok}`;
      return {
        path,
        name: path.split('/').filter(Boolean).pop() ?? path,
        size: sizeMatch ? parseInt(sizeMatch[1], 10) : 0,
        hash: hashMatch ? hashMatch[0] : '',
        isDir: path.endsWith('/'),
      };
    });
}

function fileIcon(entry: DriveEntry): React.ReactNode {
  if (entry.isDir) return <Folder size={15} style={{ color: 'var(--accent-amber)' }} />;
  const lower = entry.name.toLowerCase();
  if (lower.endsWith('.svg') || lower.endsWith('.png') || lower.endsWith('.jpg') || entry.mime?.startsWith('image/')) {
    return <FileImage size={15} style={{ color: 'var(--accent-blue)' }} />;
  }
  if (lower.endsWith('.wasm') || lower.endsWith('.toml') || lower.endsWith('.sxp') || lower.endsWith('.json')) {
    return <FileCode2 size={15} style={{ color: 'var(--accent-violet)' }} />;
  }
  if (lower.includes('.av1') || entry.mime?.startsWith('video/')) {
    return <Film size={15} style={{ color: 'var(--accent-green)' }} />;
  }
  if (lower.includes('.opus') || entry.mime?.startsWith('audio/')) {
    return <Volume2 size={15} style={{ color: 'var(--accent-amber)' }} />;
  }
  return <FileText size={15} style={{ color: 'var(--text-secondary)' }} />;
}

export const FileTreeNode: React.FC<{
  node: UiNodeRecord;
  client: SxpClient;
  activeNode: string;
  rawValue?: string;
  onNavigateUri: (uri: string) => void;
  onNotify: (msg: string) => void;
}> = ({ node, client, activeNode, rawValue, onNavigateUri, onNotify }) => {
  const entries = useMemo(() => parseFileTreePayload(rawValue), [rawValue]);
  const [mintedLinks, setMintedLinks] = useState<Record<string, string>>({});
  const [mintingPath, setMintingPath] = useState<string | null>(null);

  const shareActionPath =
    activeNode !== 'local' && activeNode !== 'xirtus.dev'
      ? `/net/${activeNode}/actions/drive_share`
      : '/actions/drive_share';

  const handleMintShare = async (entry: DriveEntry) => {
    setMintingPath(entry.path);
    const res = await client.writePath(shareActionPath, entry.path);
    if (res.status === Status.Ok) {
      const ack = await client.readPath(shareActionPath);
      const reply = ack.status === Status.Ok ? utf8Decode(ack.data).trim() : '';
      if (reply) {
        setMintedLinks((prev) => ({ ...prev, [entry.path]: reply }));
        void navigator.clipboard?.writeText(reply);
        onNotify(`Minted capability share link for ${entry.name}`);
      } else {
        onNotify(`Shared ${entry.name} (${res.written}B)`);
      }
    } else {
      onNotify(`Share rejected: ${statusName(res.status)}`);
    }
    setMintingPath(null);
  };

  return (
    <div className="glass-card" style={{ padding: 0, overflow: 'hidden' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '15px 20px',
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
          <Folder size={16} style={{ color: 'var(--accent-blue)' }} />
          <span style={{ fontWeight: 600, fontSize: 14.5 }}>{node.label || 'P2P Drive'}</span>
          <span className="badge">{entries.length} items</span>
        </div>
        {node.binding && (
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
            {node.binding}
          </span>
        )}
      </div>

      {entries.length === 0 ? (
        <div style={{ padding: 24, fontSize: 13, color: 'var(--text-tertiary)' }}>
          Waiting for drive manifest…
        </div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="clean-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Size</th>
                <th>BLAKE3</th>
                <th style={{ textAlign: 'right' }}>Share</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => {
                const minted = mintedLinks[entry.path];
                return (
                  <React.Fragment key={entry.path}>
                    <tr>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          {fileIcon(entry)}
                          <div>
                            <div style={{ fontWeight: 500, fontSize: 13 }}>{entry.name}</div>
                            <div className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                              {entry.path}
                              {entry.peers && entry.peers.length > 0 ? ` · ${entry.peers.join(', ')}` : ''}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="tabular" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                        {formatBytes(entry.size)}
                      </td>
                      <td>
                        {entry.hash ? (
                          <button
                            type="button"
                            className="pill-btn pill-btn-sm mono"
                            onClick={() => onNavigateUri(entry.hash)}
                            title={entry.hash}
                          >
                            <Hash size={10} />
                            <span>{entry.hash.slice(14, 26)}…</span>
                          </button>
                        ) : (
                          <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                        )}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="pill-btn pill-btn-sm"
                          disabled={mintingPath === entry.path}
                          onClick={() => void handleMintShare(entry)}
                        >
                          <Share2 size={11} />
                          <span>{mintingPath === entry.path ? 'Minting…' : 'Share cap://'}</span>
                        </button>
                      </td>
                    </tr>
                    {minted && (
                      <tr>
                        <td colSpan={4} style={{ background: 'var(--accent-violet-soft)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                            <span className="badge badge-violet">Capability Minted</span>
                            <code
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: 'var(--text-primary)',
                                flex: 1,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {minted}
                            </code>
                            {minted.startsWith('cap://') && (
                              <button
                                type="button"
                                className="pill-btn pill-btn-sm pill-btn-primary"
                                onClick={() => onNavigateUri(minted)}
                              >
                                Inspect Token
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export const MediaNode: React.FC<{
  node: UiNodeRecord;
  client: SxpClient;
  onNavigateUri: (uri: string) => void;
}> = ({ node, client, onNavigateUri }) => {
  const [playing, setPlaying] = useState(false);
  const [svgDataUrl, setSvgDataUrl] = useState<string | null>(null);
  const [verified, setVerified] = useState<boolean | null>(null);
  const [progress, setProgress] = useState(32);

  const isHash = node.binding.startsWith('hash://blake3:');
  const digestHex = isHash ? node.binding.slice('hash://blake3:'.length) : '';

  useEffect(() => {
    if (node.kind !== UiKind.Image || !isHash || digestHex.length !== 64) return;
    let cancelled = false;
    void client.fetchHashBlob(digestHex).then((res) => {
      if (cancelled) return;
      if (res.status === Status.Ok && res.data.byteLength > 0) {
        setVerified(res.verified);
        const text = utf8Decode(res.data).trim();
        if (text.startsWith('<svg')) {
          setSvgDataUrl(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(text)}`);
        }
      }
    });
    return () => {
      cancelled = true;
    };
  }, [client, digestHex, isHash, node.kind]);

  useEffect(() => {
    if (!playing) return;
    const timer = setInterval(() => {
      setProgress((p) => (p >= 100 ? 0 : p + 2));
    }, 260);
    return () => clearInterval(timer);
  }, [playing]);

  const kindMeta =
    node.kind === UiKind.Image
      ? { badge: 'Image', icon: <FileImage size={14} />, cls: 'badge-blue' }
      : node.kind === UiKind.Video
        ? { badge: 'AV1 Video', icon: <Film size={14} />, cls: 'badge-green' }
        : { badge: 'Opus Audio', icon: <AudioLines size={14} />, cls: 'badge-amber' };

  const waveformBars = [28, 52, 74, 42, 86, 60, 94, 48, 70, 36, 82, 64, 54, 90, 44, 68, 78, 38, 62, 46];

  return (
    <div className="media-card">
      <div className="media-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <span style={{ color: 'var(--accent-blue)', display: 'inline-flex' }}>{kindMeta.icon}</span>
          <span
            style={{
              fontWeight: 600,
              fontSize: 13.5,
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
            title={node.label}
          >
            {node.label || kindMeta.badge}
          </span>
        </div>
        <span className={`badge ${kindMeta.cls}`}>{kindMeta.badge}</span>
      </div>

      {node.kind === UiKind.Image && (
        <div className="media-stage">
          {svgDataUrl ? (
            <img src={svgDataUrl} alt={node.label} className="media-img" />
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6, padding: 20 }}>
              <FileImage size={26} style={{ color: 'var(--text-tertiary)' }} />
              <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>Content-addressed image</span>
            </div>
          )}
        </div>
      )}

      {node.kind === UiKind.Video && (
        <div className="media-stage" style={{ gap: 10, paddingBottom: 24 }}>
          <button
            type="button"
            className="play-orb"
            onClick={() => setPlaying((p) => !p)}
            title={playing ? 'Pause' : 'Play'}
          >
            {playing ? <Pause size={18} /> : <Play size={18} style={{ marginLeft: 2 }} />}
          </button>
          <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            {playing ? 'Streaming AV1 · 120 fps' : 'Hardware AV1 ready'}
          </span>
          <div className="scrubber-track">
            <div className="scrubber-fill" style={{ width: `${progress}%` }} />
          </div>
        </div>
      )}

      {node.kind === UiKind.Audio && (
        <div
          style={{
            margin: '0 16px',
            padding: '14px 16px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--glass-well)',
            border: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            gap: 12,
          }}
        >
          <button
            type="button"
            className="pill-btn pill-btn-sm pill-btn-primary"
            onClick={() => setPlaying((p) => !p)}
          >
            {playing ? <Pause size={12} /> : <Play size={12} />}
            <span>{playing ? 'Pause' : 'Play'}</span>
          </button>
          <div className="waveform-bars" aria-label="Audio waveform">
            {waveformBars.map((h, i) => {
              const active = (i / waveformBars.length) * 100 <= progress;
              const dynHeight = playing ? Math.max(20, ((h + progress * ((i % 3) + 1)) % 92) + 12) : h;
              return (
                <span
                  key={i}
                  className={`wave-bar ${active ? 'active' : ''}`}
                  style={{ height: `${Math.min(100, dynHeight)}%` }}
                />
              );
            })}
          </div>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
            48kHz
          </span>
        </div>
      )}

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 8,
          padding: '12px 16px',
        }}
      >
        {isHash ? (
          <button
            type="button"
            className="pill-btn pill-btn-sm mono"
            onClick={() => onNavigateUri(node.binding)}
            title={node.binding}
          >
            <Hash size={10} />
            <span>{digestHex.slice(0, 12)}…</span>
          </button>
        ) : (
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
            {node.binding || '—'}
          </span>
        )}
        {verified !== null && (
          <span className={`badge ${verified ? 'badge-green' : 'badge-rose'}`}>
            <ShieldCheck size={11} />
            {verified ? 'Verified' : 'Mismatch'}
          </span>
        )}
      </div>
    </div>
  );
};

const WASM_CANVAS_W = 240;
const WASM_CANVAS_H = 140;

function parseMetricInt(raw: string): number | null {
  const m = raw.match(/-?\d+(\.\d+)?/);
  if (!m) return null;
  const n = Math.round(parseFloat(m[0]));
  return Number.isFinite(n) ? Math.max(0, Math.min(255, n)) : null;
}

export const WasmAppNode: React.FC<{
  node: UiNodeRecord;
  client: SxpClient;
  activeNode: string;
  onNavigateUri: (uri: string) => void;
  onNotify: (msg: string) => void;
}> = ({ node, client, activeNode, onNavigateUri, onNotify }) => {
  const [loadState, setLoadState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [moduleMeta, setModuleMeta] = useState<{
    bytes: number;
    digestHex: string;
    fromCache: boolean;
  } | null>(null);
  const [fps, setFps] = useState<number>(60);
  const [paused, setPaused] = useState<boolean>(false);
  const [liveMetric, setLiveMetric] = useState<number>(34);
  const [pingCount, setPingCount] = useState<number>(0);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const exportsRef = useRef<WasmAppletExports | null>(null);
  const metricRef = useRef<number>(34);
  const pausedRef = useRef<boolean>(false);
  const mouseRef = useRef<{ x: number; y: number; hovering: boolean }>({
    x: Math.floor(WASM_CANVAS_W / 2),
    y: Math.floor(WASM_CANVAS_H / 2),
    hovering: false,
  });
  const onNotifyRef = useRef(onNotify);
  onNotifyRef.current = onNotify;
  pausedRef.current = paused;

  const pkuDomain = client.getMetrics().pkuDomain;
  const isHash = node.binding.startsWith('hash://blake3:');
  const digestHex = isHash ? node.binding.slice('hash://blake3:'.length) : '';

  // Bind live://local/telemetry/cpu into the WASM host import metric
  useEffect(() => {
    let cancelled = false;
    let unsub: (() => void) | null = null;

    void client
      .subscribeStream('live://local/telemetry/cpu', (bytes) => {
        if (cancelled) return;
        const parsed = parseMetricInt(utf8Decode(bytes));
        if (parsed !== null) {
          metricRef.current = parsed;
          setLiveMetric(parsed);
        }
      })
      .then((fn) => {
        if (cancelled) fn();
        else unsub = fn;
      })
      .catch(() => {
        // Fallback to live client metrics if stream path unavailable
      });

    return () => {
      cancelled = true;
      if (unsub) unsub();
    };
  }, [client]);

  // Load, BLAKE3-verify, instantiate, and run 60fps requestAnimationFrame loop
  useEffect(() => {
    let cancelled = false;
    let rafId: number | null = null;
    exportsRef.current = null;
    setLoadState('loading');
    setErrorMsg(null);

    if (!isHash || digestHex.length !== 64) {
      setLoadState('error');
      setErrorMsg(`WasmApp node requires a hash://blake3:<64-hex> binding (got "${node.binding || 'empty'}")`);
      return;
    }

    const pingPath =
      activeNode !== 'local' && activeNode !== 'xirtus.dev'
        ? `/net/${activeNode}/actions/ping`
        : '/actions/ping';

    const imports: WebAssembly.Imports = {
      sxp_host: {
        read_metric: () => {
          const val = metricRef.current;
          if (val > 0) return val | 0;
          const m = client.getMetrics();
          return (((m.totalFramesRx * 7 + Math.round(m.lastRttMs * 10)) % 90) + 10) | 0;
        },
        emit_action: (code: number) => {
          const cap = client.getActiveCap();
          const currentPku = client.getMetrics().pkuDomain;
          try {
            authorizeCapToken(cap, pingPath, Rights.WRITE, currentPku);
          } catch (err) {
            const reason = err instanceof Error ? err.message : 'Capability denied';
            onNotifyRef.current(`Blocked by CapToken / PKU D${currentPku}: ${reason}`);
            return;
          }

          void client
            .writePath(pingPath, `wasm_ping=${code};action_id=${node.actionId}`)
            .then((res) => {
              if (res.status === Status.Ok) {
                setPingCount((c) => c + 1);
                onNotifyRef.current(
                  `WASM emit_action(${code}) -> ${pingPath} (${res.written}B · PKU D${currentPku})`,
                );
              } else {
                onNotifyRef.current(`WASM emit_action(${code}) rejected: ${statusName(res.status)}`);
              }
            })
            .catch((err) => {
              onNotifyRef.current(
                `WASM emit_action(${code}) failed: ${err instanceof Error ? err.message : String(err)}`,
              );
            });
        },
      },
    };

    void loadVerifiedWasmModule(client, node.binding)
      .then(async (verified) => {
        if (cancelled) return;
        const instance = await WebAssembly.instantiate(verified.module, imports);
        if (cancelled) return;

        const exports = instance.exports as WasmAppletExports;
        if (
          !(exports.memory instanceof WebAssembly.Memory) ||
          typeof exports.render_frame !== 'function'
        ) {
          throw new Error('WASM module missing required exports: memory, render_frame');
        }

        exportsRef.current = exports;
        setModuleMeta({
          bytes: verified.bytes,
          digestHex: verified.digestHex,
          fromCache: verified.fromCache,
        });
        setLoadState('ready');

        let tick = 0;
        let framesSinceSample = 0;
        let lastFpsSample = performance.now();

        const renderLoop = (now: number) => {
          if (cancelled) return;
          rafId = requestAnimationFrame(renderLoop);

          if (pausedRef.current) {
            lastFpsSample = now;
            framesSinceSample = 0;
            return;
          }

          const canvas = canvasRef.current;
          const ctx = canvas?.getContext('2d');
          if (!canvas || !ctx) return;

          tick = (tick + 1) | 0;
          const mx = mouseRef.current.hovering
            ? mouseRef.current.x
            : Math.round(WASM_CANVAS_W * 0.5 + Math.cos(tick * 0.025) * (WASM_CANVAS_W * 0.32));
          const my = mouseRef.current.hovering
            ? mouseRef.current.y
            : Math.round(WASM_CANVAS_H * 0.5 + Math.sin(tick * 0.033) * (WASM_CANVAS_H * 0.28));

          const expectedBytes = WASM_CANVAS_W * WASM_CANVAS_H * 4;
          const written = exports.render_frame(WASM_CANVAS_W, WASM_CANVAS_H, tick, mx, my);
          if (written >= expectedBytes && exports.memory.buffer.byteLength >= expectedBytes) {
            const rgba = new Uint8ClampedArray(exports.memory.buffer, 0, expectedBytes);
            ctx.putImageData(new ImageData(rgba, WASM_CANVAS_W, WASM_CANVAS_H), 0, 0);
          }

          framesSinceSample++;
          const elapsed = now - lastFpsSample;
          if (elapsed >= 400) {
            setFps(Math.min(120, Math.round((framesSinceSample * 1000) / elapsed)));
            framesSinceSample = 0;
            lastFpsSample = now;
          }
        };

        rafId = requestAnimationFrame(renderLoop);
      })
      .catch((err) => {
        if (cancelled) return;
        setLoadState('error');
        setErrorMsg(err instanceof Error ? err.message : String(err));
      });

    return () => {
      cancelled = true;
      if (rafId !== null) cancelAnimationFrame(rafId);
      exportsRef.current = null;
    };
  }, [activeNode, client, digestHex, isHash, node.actionId, node.binding]);

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const x = Math.max(0, Math.min(WASM_CANVAS_W - 1, Math.round(((e.clientX - rect.left) / rect.width) * WASM_CANVAS_W)));
    const y = Math.max(0, Math.min(WASM_CANVAS_H - 1, Math.round(((e.clientY - rect.top) / rect.height) * WASM_CANVAS_H)));
    mouseRef.current = { x, y, hovering: true };
  };

  const handleEmitHostAction = () => {
    const exports = exportsRef.current;
    if (!exports || typeof exports.trigger_ping !== 'function') {
      onNotify('WASM applet is not ready or lacks trigger_ping export');
      return;
    }
    exports.trigger_ping(42);
  };

  return (
    <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
          <Box size={16} style={{ color: 'var(--accent-violet)' }} />
          <span style={{ fontWeight: 600, fontSize: 14 }}>{node.label || 'Sandboxed WASM Applet'}</span>
        </div>
        <span className="badge badge-violet">PKU Domain D{pkuDomain}</span>
      </div>

      {/* Metadata Pills */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
        {loadState === 'ready' && moduleMeta && (
          <>
            <span className="badge badge-green">
              <ShieldCheck size={11} />
              BLAKE3 Verified
            </span>
            <span className="badge mono tabular">{moduleMeta.bytes.toLocaleString()} B</span>
            <span className={`badge ${moduleMeta.fromCache ? 'badge-blue' : 'badge-amber'}`}>
              {moduleMeta.fromCache ? 'Cache Hit' : 'Swarm Fetch'}
            </span>
            <span className="badge mono tabular">{paused ? 'Paused' : `${fps} fps`}</span>
            <span className="badge mono tabular">
              <Zap size={10} />
              CPU {liveMetric}%
            </span>
          </>
        )}
        {loadState === 'loading' && (
          <span className="badge badge-amber">Verifying BLAKE3 &amp; compiling WASM…</span>
        )}
        {loadState === 'error' && (
          <span className="badge badge-rose">
            <AlertTriangle size={11} />
            Sandbox Halted
          </span>
        )}
      </div>

      {/* Live WASM Linear-Memory Framebuffer Canvas */}
      <div
        style={{
          position: 'relative',
          borderRadius: 'var(--radius-md)',
          overflow: 'hidden',
          border: '1px solid var(--border-subtle)',
          background: '#080b12',
          aspectRatio: `${WASM_CANVAS_W} / ${WASM_CANVAS_H}`,
        }}
      >
        <canvas
          ref={canvasRef}
          width={WASM_CANVAS_W}
          height={WASM_CANVAS_H}
          onMouseMove={handleMouseMove}
          onMouseLeave={() => {
            mouseRef.current.hovering = false;
          }}
          style={{
            width: '100%',
            height: '100%',
            display: 'block',
            cursor: loadState === 'ready' ? 'crosshair' : 'default',
          }}
        />

        {loadState === 'loading' && (
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: 12,
              color: 'var(--text-secondary)',
              background: 'rgba(8, 11, 18, 0.72)',
            }}
          >
            Fetching hash://blake3 WASM…
          </div>
        )}

        {loadState === 'error' && (
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 6,
              padding: 16,
              textAlign: 'center',
              background: 'rgba(18, 8, 12, 0.84)',
              color: 'var(--accent-rose)',
              fontSize: 12,
            }}
          >
            <AlertTriangle size={18} />
            <span className="mono">{errorMsg}</span>
          </div>
        )}
      </div>

      {/* Footer Actions */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        {isHash ? (
          <button
            type="button"
            className="pill-btn pill-btn-sm mono"
            onClick={() => onNavigateUri(node.binding)}
            title={node.binding}
          >
            <Hash size={10} />
            <span>{digestHex.slice(0, 12)}…</span>
          </button>
        ) : (
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
            {node.binding || '—'}
          </span>
        )}

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <button
            type="button"
            className="pill-btn pill-btn-sm"
            disabled={loadState !== 'ready'}
            onClick={() => setPaused((p) => !p)}
            title={paused ? 'Resume render loop' : 'Pause render loop'}
          >
            {paused ? <Play size={11} /> : <Pause size={11} />}
            <span>{paused ? 'Resume' : 'Pause'}</span>
          </button>

          <button
            type="button"
            className="pill-btn pill-btn-sm pill-btn-primary"
            disabled={loadState !== 'ready'}
            onClick={handleEmitHostAction}
          >
            <Zap size={11} />
            <span>Emit Host Action{pingCount > 0 ? ` (#${pingCount})` : ''}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
