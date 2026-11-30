import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronRight,
  FileCode2,
  Folder,
  Radio,
  RotateCw,
  Search,
  Send,
  Square,
} from 'lucide-react';
import { SxpClient } from '../sxp/client';
import { parseUiTree, UI_KIND_NAMES, UI_MAGIC } from '../sxp/ui';
import { formatHexDump, Status, statusName, utf8Decode } from '../sxp/wire';

interface Props {
  client: SxpClient;
  initialPath?: string;
  reloadKey?: number;
  onNotify: (msg: string) => void;
}

type ViewMode = 'utf8' | 'hex' | 'sxui';

export const NamespaceExplorer: React.FC<Props> = ({
  client,
  initialPath = '/telemetry/summary',
  reloadKey = 0,
  onNotify,
}) => {
  const paths = useMemo(() => client.listNamespacePaths(), [client]);
  const [filter, setFilter] = useState('');
  const [selectedPath, setSelectedPath] = useState(initialPath);
  const [viewMode, setViewMode] = useState<ViewMode>('utf8');
  const [rawBytes, setRawBytes] = useState<Uint8Array>(new Uint8Array(0));
  const [lastStatus, setLastStatus] = useState<Status>(Status.Ok);
  const [lastMeta, setLastMeta] = useState<{ bytes: number; rttMs: number }>({ bytes: 0, rttMs: 0 });
  const [writeInput, setWriteInput] = useState('');
  const [streaming, setStreaming] = useState(false);
  const [streamEvents, setStreamEvents] = useState<Array<{ ts: string; bytes: number; text: string }>>([]);

  useEffect(() => {
    if (initialPath) {
      setSelectedPath(initialPath);
    }
  }, [initialPath]);

  const readSelected = async (path: string) => {
    const res = await client.readPath(path);
    setLastStatus(res.status);
    setRawBytes(res.data);
    setLastMeta({ bytes: res.frameBytes, rttMs: res.rttMs });

    if (res.data.byteLength >= 4) {
      const magic = new DataView(res.data.buffer, res.data.byteOffset, 4).getUint32(0, true);
      if (magic === UI_MAGIC) {
        setViewMode('sxui');
        return;
      }
    }
    setViewMode((prev) => (prev === 'sxui' ? 'utf8' : prev));
  };

  useEffect(() => {
    void readSelected(selectedPath);
  }, [selectedPath, client, reloadKey]);

  useEffect(() => {
    if (!streaming) return;
    let unsub: (() => void) | null = null;
    let cancelled = false;

    void client
      .subscribeStream(selectedPath, (bytes) => {
        if (cancelled) return;
        setRawBytes(bytes);
        setLastStatus(Status.Ok);
        const ts = new Date().toISOString().slice(11, 23);
        setStreamEvents((prev) => [
          { ts, bytes: bytes.byteLength, text: utf8Decode(bytes) },
          ...prev.slice(0, 19),
        ]);
      })
      .then((fn) => {
        if (cancelled) fn();
        else unsub = fn;
      });

    return () => {
      cancelled = true;
      if (unsub) unsub();
    };
  }, [streaming, selectedPath, client]);

  const grouped = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const map = new Map<string, string[]>();
    for (const p of paths) {
      if (q && !p.toLowerCase().includes(q)) continue;
      const parts = p.split('/').filter(Boolean);
      const dir = parts.length > 1 ? `/${parts[0]}` : '/';
      const list = map.get(dir) ?? [];
      list.push(p);
      map.set(dir, list);
    }
    return Array.from(map.entries());
  }, [paths, filter]);

  const sxuiDecoded = useMemo(() => {
    if (rawBytes.byteLength < 16) return null;
    try {
      return parseUiTree(rawBytes);
    } catch {
      return null;
    }
  }, [rawBytes]);

  const breadcrumbs = useMemo(() => {
    const segs = selectedPath.split('/').filter(Boolean);
    return segs.length > 0 ? segs : ['/'];
  }, [selectedPath]);

  const handleWrite = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await client.writePath(selectedPath, writeInput);
    if (res.status === Status.Ok) {
      onNotify(`Wrote ${res.written}B to ${selectedPath}`);
      setWriteInput('');
      await readSelected(selectedPath);
    } else {
      onNotify(`Write rejected: ${statusName(res.status)}`);
    }
  };

  return (
    <div className="finder-layout">
      {/* Left Finder Column */}
      <aside className="finder-sidebar">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '0 4px' }}>
          <span style={{ fontSize: 13, fontWeight: 600 }}>Namespace</span>
          <span className="badge">{paths.length}</span>
        </div>

        <div style={{ position: 'relative' }}>
          <Search
            size={13}
            style={{
              position: 'absolute',
              left: 11,
              top: '50%',
              transform: 'translateY(-50%)',
              color: 'var(--text-tertiary)',
              pointerEvents: 'none',
            }}
          />
          <input
            className="glass-input"
            style={{ height: 34, paddingLeft: 32, fontSize: 12.5 }}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter paths…"
          />
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {grouped.map(([dir, entries]) => (
            <div key={dir}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '2px 8px 6px',
                  fontSize: 11,
                  fontWeight: 600,
                  color: 'var(--text-tertiary)',
                }}
              >
                <Folder size={12} style={{ color: 'var(--accent-blue)' }} />
                <span className="mono">{dir}</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {entries.map((p) => {
                  const active = p === selectedPath;
                  const leaf = p.replace(dir === '/' ? '' : dir, '') || p;
                  return (
                    <button
                      key={p}
                      type="button"
                      onClick={() => {
                        setStreaming(false);
                        setStreamEvents([]);
                        setSelectedPath(p);
                      }}
                      className={`finder-file-btn mono ${active ? 'active' : ''}`}
                    >
                      <FileCode2 size={13} style={{ flexShrink: 0, opacity: 0.75 }} />
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {leaf}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </aside>

      {/* Right Preview & Inspector Pane */}
      <div className="finder-main">
        {/* Path Breadcrumbs & Action Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="breadcrumbs">
              <span style={{ color: 'var(--text-tertiary)', fontWeight: 500 }}>live://local</span>
              {breadcrumbs.map((seg, i) => (
                <React.Fragment key={`${seg}-${i}`}>
                  <ChevronRight size={13} style={{ color: 'var(--text-tertiary)' }} />
                  <span className="breadcrumb-seg">{seg}</span>
                </React.Fragment>
              ))}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }} className="tabular">
              {rawBytes.byteLength} B payload · {lastMeta.bytes} B wire frame · {lastMeta.rttMs.toFixed(2)} ms
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className={`badge ${lastStatus === Status.Ok ? 'badge-green' : 'badge-rose'}`}>
              {statusName(lastStatus)}
            </span>

            <button
              type="button"
              className={`pill-btn pill-btn-sm ${streaming ? 'pill-btn-green' : ''}`}
              onClick={() => setStreaming((s) => !s)}
            >
              {streaming ? <Square size={11} /> : <Radio size={12} />}
              <span>{streaming ? 'Stop Stream' : 'Live Stream'}</span>
            </button>

            <button
              type="button"
              className="icon-btn"
              onClick={() => void readSelected(selectedPath)}
              title="Read file"
            >
              <RotateCw size={14} />
            </button>
          </div>
        </div>

        {/* Segmented Control */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div className="segmented" role="tablist">
            <button
              type="button"
              className={`segmented-btn ${viewMode === 'utf8' ? 'active' : ''}`}
              onClick={() => setViewMode('utf8')}
            >
              Preview
            </button>
            <button
              type="button"
              className={`segmented-btn ${viewMode === 'hex' ? 'active' : ''}`}
              onClick={() => setViewMode('hex')}
            >
              Hex Dump
            </button>
            {sxuiDecoded && (
              <button
                type="button"
                className={`segmented-btn ${viewMode === 'sxui' ? 'active' : ''}`}
                onClick={() => setViewMode('sxui')}
              >
                SXUI Tree ({sxuiDecoded.nodes.length})
              </button>
            )}
          </div>
        </div>

        {/* Content Preview Surface */}
        <div className="glass-card" style={{ padding: 18, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {lastStatus !== Status.Ok ? (
            <div
              className="code-well"
              style={{
                color: 'var(--accent-rose)',
                borderColor: 'var(--accent-rose-border)',
                background: 'var(--accent-rose-soft)',
              }}
            >
              {statusName(lastStatus)} — Access to "{selectedPath}" denied by active capability or PKU domain.
            </div>
          ) : viewMode === 'hex' ? (
            <div className="code-well" style={{ whiteSpace: 'pre' }}>
              {formatHexDump(rawBytes)}
            </div>
          ) : viewMode === 'sxui' && sxuiDecoded ? (
            <div style={{ maxHeight: 380, overflowY: 'auto' }}>
              <table className="clean-table mono" style={{ fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Kind</th>
                    <th>Flags</th>
                    <th>Parent</th>
                    <th>Label</th>
                    <th>Binding</th>
                  </tr>
                </thead>
                <tbody>
                  {sxuiDecoded.nodes.map((n) => (
                    <tr key={n.index}>
                      <td style={{ color: 'var(--text-tertiary)' }}>{n.index}</td>
                      <td style={{ color: 'var(--accent-blue)' }}>{UI_KIND_NAMES[n.kind]}</td>
                      <td style={{ color: 'var(--text-tertiary)' }}>
                        0x{n.flags.toString(16).padStart(2, '0')}
                      </td>
                      <td style={{ color: 'var(--text-tertiary)' }}>
                        {n.parent === 0xffff ? 'ROOT' : n.parent}
                      </td>
                      <td>{n.label || '—'}</td>
                      <td style={{ color: 'var(--text-secondary)' }}>{n.binding || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="code-well" style={{ whiteSpace: 'pre-wrap' }}>
              {rawBytes.byteLength > 0 ? utf8Decode(rawBytes) : '(empty synthetic file)'}
            </div>
          )}

          {/* Clean Write Action Bar */}
          <form onSubmit={handleWrite} style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <input
              className="glass-input"
              value={writeInput}
              onChange={(e) => setWriteInput(e.target.value)}
              placeholder={`Write payload to ${selectedPath}…`}
            />
            <button type="submit" className="pill-btn pill-btn-primary">
              <Send size={13} />
              <span>Write</span>
            </button>
          </form>
        </div>

        {/* Live Stream Feed */}
        {streamEvents.length > 0 && (
          <div className="glass-card" style={{ padding: 18 }}>
            <div className="card-header" style={{ marginBottom: 12 }}>
              <span className="card-title">
                <span className="live-dot gateway" />
                Live Stream Feed
              </span>
              <span className="badge badge-green">{streamEvents.length} pushes</span>
            </div>
            <div className="code-well" style={{ maxHeight: 220, whiteSpace: 'pre-wrap' }}>
              {streamEvents
                .map((ev) => `[${ev.ts}] (${ev.bytes} B)\n${ev.text}`)
                .join('\n\n')}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
