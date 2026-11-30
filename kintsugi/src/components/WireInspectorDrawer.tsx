import React, { useState } from 'react';
import { Radio, X } from 'lucide-react';
import { ClientMetrics, WireLogEntry } from '../sxp/client';
import { formatHexDump } from '../sxp/wire';

interface Props {
  entries: WireLogEntry[];
  metrics: ClientMetrics;
  onClose: () => void;
}

function formatSavedBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export const WireInspectorDrawer: React.FC<Props> = ({ entries, metrics, onClose }) => {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const selected = entries.find((e) => e.id === selectedId) ?? entries[0] ?? null;

  return (
    <div
      className="wire-sheet-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="wire-sheet" aria-label="SXP9 Wire Inspector">
        <div
          className="wire-sheet-head"
          style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <Radio size={15} style={{ color: 'var(--accent-blue)' }} />
              <div>
                <div style={{ fontSize: 14, fontWeight: 600, letterSpacing: '-0.015em', display: 'flex', alignItems: 'center', gap: 7 }}>
                  <span>Kintsugi Wire Inspector</span>
                  <span className="kintsugi-dot" />
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>
                  SXP9 · {entries.length} binary frames · 32B Header · 8B Aligned
                </div>
              </div>
            </div>

            <button type="button" className="icon-btn" onClick={onClose} title="Close Inspector">
              <X size={16} />
            </button>
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              flexWrap: 'wrap',
              fontSize: 11,
              fontFamily: 'var(--font-mono)',
            }}
          >
            <span className="badge badge-green" style={{ fontSize: 10.5, fontWeight: 500 }}>
              ETag Cache Hits: {metrics.cacheHits}
            </span>
            <span className="badge badge-blue" style={{ fontSize: 10.5, fontWeight: 500 }}>
              LZ Saved: {formatSavedBytes(metrics.compressionBytesSaved)}
            </span>
            <span style={{ marginLeft: 'auto', color: 'var(--text-tertiary)', fontSize: 11 }}>
              TX {metrics.totalFramesTx} · RX {metrics.totalFramesRx}
            </span>
          </div>
        </div>

        <div className="wire-sheet-list">
          {entries.length === 0 ? (
            <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-tertiary)', fontSize: 13 }}>
              No SXP9 frames captured yet.
            </div>
          ) : (
            entries.map((e) => {
              const isSel = selected?.id === e.id;
              const badgeCls =
                e.direction === 'TX'
                  ? 'badge-blue'
                  : e.direction === 'PUSH'
                    ? 'badge-amber'
                    : 'badge-green';

              return (
                <button
                  key={e.id}
                  type="button"
                  onClick={() => setSelectedId(e.id)}
                  className={`wire-frame-row ${isSel ? 'selected' : ''}`}
                >
                  <span className={`badge ${badgeCls}`} style={{ justifyContent: 'center', fontSize: 10 }}>
                    {e.direction}
                  </span>
                  <span style={{ color: 'var(--text-tertiary)' }}>#{e.seq.toString()}</span>
                  <span
                    style={{
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {e.ops.join(' + ')}
                    <span style={{ color: 'var(--text-tertiary)', marginLeft: 6 }}>
                      {e.statuses.join(', ')}
                    </span>
                  </span>
                  <span style={{ textAlign: 'right', color: 'var(--text-secondary)' }}>
                    {e.bytes} B
                  </span>
                  <span style={{ textAlign: 'right', color: 'var(--text-tertiary)' }}>
                    {e.rttMs !== undefined ? `${e.rttMs.toFixed(2)}ms` : `D${e.pkuDomain}`}
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="wire-sheet-hex">
          {selected ? (
            <>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  marginBottom: 8,
                  color: 'var(--text-tertiary)',
                  fontSize: 11,
                }}
              >
                <span>
                  Frame #{selected.seq.toString()} · {selected.direction} · PKU Domain D{selected.pkuDomain}
                </span>
                <span>{selected.bytes} bytes</span>
              </div>
              <div style={{ whiteSpace: 'pre' }}>{formatHexDump(selected.raw, 512)}</div>
            </>
          ) : (
            <div style={{ color: 'var(--text-tertiary)' }}>Select a frame to inspect raw SXP9 bytes.</div>
          )}
        </div>
      </aside>
    </div>
  );
};
