import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  CloudUpload,
  Copy,
  Download,
  FileText,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { parseSxpUri } from '../sxp/cap';
import { SxpClient } from '../sxp/client';
import { SwarmBlobMeta } from '../sxp/simulator';
import { formatHexDump, Status, statusName, utf8Decode } from '../sxp/wire';

interface Props {
  client: SxpClient;
  initialHashUri?: string;
  onNotify: (msg: string) => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export const SwarmBlobManager: React.FC<Props> = ({
  client,
  initialHashUri,
  onNotify,
}) => {
  const [blobs, setBlobs] = useState<SwarmBlobMeta[]>(() => client.listSwarmBlobs());
  const [dragging, setDragging] = useState(false);
  const [fetchUri, setFetchUri] = useState(
    initialHashUri || (blobs[0] ? `hash://blake3:${blobs[0].digestHex}` : ''),
  );
  const [fetchResult, setFetchResult] = useState<{
    uri: string;
    name: string;
    status: Status;
    verified: boolean;
    computedHex: string;
    chunksFetched: number;
    data: Uint8Array;
  } | null>(null);
  const [previewMode, setPreviewMode] = useState<'utf8' | 'hex'>('utf8');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setBlobs(client.listSwarmBlobs());
  }, [client]);

  useEffect(() => {
    if (initialHashUri && initialHashUri.startsWith('hash://blake3:')) {
      setFetchUri(initialHashUri);
      void handleFetch(initialHashUri);
    }
  }, [initialHashUri]);

  const handleFileUpload = async (file: File) => {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const meta = await client.pinSwarmBlob(file.name, bytes, file.type || 'application/octet-stream');
    setBlobs(client.listSwarmBlobs());
    const uri = `hash://blake3:${meta.digestHex}`;
    setFetchUri(uri);
    const suffix = meta.gatewayStatus === Status.Ok ? ' · persisted to lugosid' : '';
    onNotify(`Pinned "${file.name}" (${formatBytes(meta.size)})${suffix}`);
  };

  const handleFetch = async (uriToFetch = fetchUri) => {
    const parsed = parseSxpUri(uriToFetch);
    if ('error' in parsed || parsed.scheme !== 'hash') {
      onNotify('Enter a valid hash://blake3:<64-hex> URI');
      return;
    }
    const res = await client.fetchHashBlob(parsed.digestHex);
    const meta = client.simulator.getBlobMeta(parsed.digestHex);
    setFetchResult({
      uri: `hash://blake3:${parsed.digestHex}`,
      name: meta?.name ?? `${parsed.digestHex.slice(0, 12)}.bin`,
      status: res.status,
      verified: res.verified,
      computedHex: res.computedHex,
      chunksFetched: res.chunksFetched,
      data: res.data,
    });
    if (res.status === Status.Ok && res.verified) {
      onNotify(`Verified BLAKE3 integrity (${formatBytes(res.data.byteLength)})`);
    } else {
      onNotify(`Fetch failed: ${statusName(res.status)}`);
    }
  };

  const handleDownload = () => {
    if (!fetchResult || fetchResult.data.byteLength === 0) return;
    const copy = new Uint8Array(fetchResult.data.byteLength);
    copy.set(fetchResult.data);
    const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fetchResult.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="stage-scroll">
      <div className="stage-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Swarm Vault</h1>
            <div className="page-subtitle">
              <span>Content-addressed BLAKE3 storage across your mesh</span>
            </div>
          </div>
          <span className="badge badge-amber">{blobs.length} pinned blobs</span>
        </div>

        <div className="two-col-grid">
          {/* AirDrop / iCloud-inspired Dropzone */}
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <span className="card-title">Pin to Vault</span>
              <span className="badge">64 KiB Chunks</span>
            </div>

            <div
              className={`dropzone ${dragging ? 'dragging' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                const f = e.dataTransfer.files?.[0];
                if (f) void handleFileUpload(f);
              }}
              onClick={() => fileInputRef.current?.click()}
            >
              <input
                ref={fileInputRef}
                type="file"
                style={{ display: 'none' }}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleFileUpload(f);
                  e.target.value = '';
                }}
              />
              <span
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: '50%',
                  background: 'var(--accent-blue-soft)',
                  color: 'var(--accent-blue)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                <CloudUpload size={20} />
              </span>
              <div style={{ fontWeight: 600, fontSize: 14 }}>
                Drop a file or click to pin
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                Hashed locally with BLAKE3-256 · Immutable hash:// address
              </div>
            </div>
          </div>

          {/* Fetch & Verify Card */}
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <span className="card-title">
                <ShieldCheck size={16} style={{ color: 'var(--accent-green)' }} />
                Verify by Hash
              </span>
              <span className="badge badge-green">BLAKE3-256</span>
            </div>

            <div style={{ display: 'flex', gap: 8 }}>
              <input
                className="glass-input mono"
                style={{ fontSize: 12 }}
                value={fetchUri}
                onChange={(e) => setFetchUri(e.target.value)}
                placeholder="hash://blake3:<64-hex>"
              />
              <button
                type="button"
                className="pill-btn pill-btn-primary"
                onClick={() => void handleFetch(fetchUri)}
              >
                <Search size={13} />
                <span>Verify</span>
              </button>
            </div>

            {fetchResult ? (
              <div
                style={{
                  padding: '13px 15px',
                  borderRadius: 'var(--radius-md)',
                  background: fetchResult.verified ? 'var(--accent-green-soft)' : 'var(--accent-rose-soft)',
                  border: `1px solid ${fetchResult.verified ? 'var(--accent-green-border)' : 'var(--accent-rose-border)'}`,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  {fetchResult.verified ? (
                    <CheckCircle2 size={18} style={{ color: 'var(--accent-green)', flexShrink: 0 }} />
                  ) : (
                    <XCircle size={18} style={{ color: 'var(--accent-rose)', flexShrink: 0 }} />
                  )}
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>
                      {fetchResult.verified
                        ? `Verified · ${formatBytes(fetchResult.data.byteLength)}`
                        : `Verification failed (${statusName(fetchResult.status)})`}
                    </div>
                    {fetchResult.computedHex && (
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          color: 'var(--text-secondary)',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {fetchResult.computedHex.slice(0, 36)}…
                      </div>
                    )}
                  </div>
                </div>

                {fetchResult.verified && (
                  <button type="button" className="pill-btn pill-btn-green pill-btn-sm" onClick={handleDownload}>
                    <Download size={12} />
                    <span>Save</span>
                  </button>
                )}
              </div>
            ) : (
              <div style={{ fontSize: 12.5, color: 'var(--text-tertiary)', paddingTop: 4 }}>
                Select any pinned file below or paste a <span className="mono">hash://blake3:</span> URI to fetch chunks and verify integrity.
              </div>
            )}
          </div>
        </div>

        {/* Verified File Cards Grid */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ fontSize: 15, fontWeight: 600, letterSpacing: '-0.015em' }}>
            Pinned Files
          </div>

          <div className="blob-cards-grid">
            {blobs.map((b) => {
              const uri = `hash://blake3:${b.digestHex}`;
              return (
                <div key={b.digestHex} className="blob-card">
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                      <span
                        style={{
                          width: 34,
                          height: 34,
                          borderRadius: 10,
                          background: 'var(--glass-pill)',
                          color: 'var(--accent-amber)',
                          display: 'inline-flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          flexShrink: 0,
                        }}
                      >
                        <FileText size={16} />
                      </span>
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: 13.5,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={b.name}
                        >
                          {b.name}
                        </div>
                        <div className="tabular" style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>
                          {formatBytes(b.size)} · {b.chunks} chunk{b.chunks === 1 ? '' : 's'}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div
                    className="mono"
                    style={{
                      fontSize: 11,
                      color: 'var(--text-secondary)',
                      padding: '6px 10px',
                      borderRadius: 8,
                      background: 'var(--glass-well)',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={uri}
                  >
                    blake3:{b.digestHex.slice(0, 28)}…
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                      {b.peers.map((p) => (
                        <span key={p} className="badge" style={{ fontSize: 10.5 }}>
                          {p}
                        </span>
                      ))}
                    </div>

                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="pill-btn pill-btn-sm pill-btn-primary"
                        onClick={() => {
                          setFetchUri(uri);
                          void handleFetch(uri);
                        }}
                      >
                        Verify
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 30, height: 30 }}
                        onClick={() => {
                          void navigator.clipboard?.writeText(uri);
                          onNotify('Copied hash:// URI');
                        }}
                        title="Copy hash:// URI"
                      >
                        <Copy size={13} />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Verified Payload Preview */}
        {fetchResult && fetchResult.verified && (
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <span className="card-title">{fetchResult.name}</span>
              <div className="segmented">
                <button
                  type="button"
                  className={`segmented-btn ${previewMode === 'utf8' ? 'active' : ''}`}
                  onClick={() => setPreviewMode('utf8')}
                >
                  Text
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${previewMode === 'hex' ? 'active' : ''}`}
                  onClick={() => setPreviewMode('hex')}
                >
                  Hex
                </button>
              </div>
            </div>
            <div className="code-well" style={{ whiteSpace: previewMode === 'utf8' ? 'pre-wrap' : 'pre' }}>
              {previewMode === 'utf8'
                ? utf8Decode(fetchResult.data.subarray(0, 8192))
                : formatHexDump(fetchResult.data)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
