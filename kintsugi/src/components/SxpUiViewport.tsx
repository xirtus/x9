import React, { useEffect, useId, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Binary,
  Cpu,
  Play,
  RotateCw,
} from 'lucide-react';
import { SxpClient, xpNodeToUiPath } from '../sxp/client';
import {
  DecodedUiTree,
  getChildren,
  parseUiTree,
  UI_KIND_NAMES,
  UiKind,
  UiNodeRecord,
  UiStyle,
} from '../sxp/ui';
import { formatHexDump, Status, statusName, utf8Decode } from '../sxp/wire';
import { MeshTopologyCanvas } from './MeshTopologyCanvas';
import {
  FileTreeNode,
  MediaNode,
  PresenceBarNode,
  RichTextNode,
  WasmAppNode,
} from './SxpRichNodes';

interface Props {
  client: SxpClient;
  activeNode: string;
  activePath?: string;
  reloadKey?: number;
  onNavigateUri: (uri: string) => void;
  onNotify: (msg: string) => void;
}

/** Smooth soft-gradient SVG area sparkline (zero jagged neon lines) */
const AreaSparkline: React.FC<{ values: number[]; accent?: boolean }> = ({ values, accent }) => {
  const gradId = useId();
  if (values.length < 2) return null;

  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const w = 112;
  const h = 34;
  const padY = 4;

  const points = values.map((v, i) => ({
    x: (i / (values.length - 1)) * w,
    y: h - padY - ((v - min) / span) * (h - padY * 2),
  }));

  // Smooth cubic bezier path through points
  let linePath = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const cx = ((p0.x + p1.x) / 2).toFixed(1);
    linePath += ` C ${cx} ${p0.y.toFixed(1)}, ${cx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }

  const areaPath = `${linePath} L ${w} ${h} L 0 ${h} Z`;
  const stroke = accent ? 'var(--accent-blue)' : 'var(--accent-green)';

  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} style={{ overflow: 'visible', flexShrink: 0 }}>
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.28" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path
        d={linePath}
        fill="none"
        stroke={stroke}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};

function parseFirstNumber(text: string): number | null {
  const m = text.match(/-?\d+(\.\d+)?/);
  return m ? parseFloat(m[0]) : null;
}

export const SxpUiViewport: React.FC<Props> = ({
  client,
  activeNode,
  activePath = '/',
  reloadKey = 0,
  onNavigateUri,
  onNotify,
}) => {
  const [tree, setTree] = useState<DecodedUiTree | null>(null);
  const [frameMeta, setFrameMeta] = useState<{ bytes: number; rttMs: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [liveValues, setLiveValues] = useState<Record<string, string>>({});
  const [history, setHistory] = useState<Record<string, number[]>>({});
  const [inputValues, setInputValues] = useState<Record<string, string>>({});
  const [showRawSxui, setShowRawSxui] = useState(false);
  const [localReload, setLocalReload] = useState(0);

  const uiPath = useMemo(() => xpNodeToUiPath(activeNode, activePath), [activeNode, activePath]);
  const transportMode = client.getMetrics().mode;

  // Fetch /ui/index via a single pipelined Walk + Read + Clunk compound frame
  useEffect(() => {
    let cancelled = false;
    setError(null);

    (async () => {
      try {
        const res = await client.readPath(uiPath);
        if (cancelled) return;
        if (res.status !== Status.Ok) {
          setTree(null);
          setError(`SXP9 ${statusName(res.status)} while reading ${uiPath}`);
          return;
        }
        const decoded = parseUiTree(res.data);
        setTree(decoded);
        setFrameMeta({ bytes: res.frameBytes, rttMs: res.rttMs });
      } catch (e) {
        if (!cancelled) {
          setTree(null);
          setError(e instanceof Error ? e.message : String(e));
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [client, uiPath, localReload, reloadKey, transportMode]);

  // Subscribe to all live:// bindings declared in the decoded SXUI tree
  useEffect(() => {
    if (!tree) return;
    const bindingSet = new Set<string>();
    for (const n of tree.nodes) {
      if (!n.binding.startsWith('live://')) continue;
      if (
        n.kind === UiKind.Metric ||
        n.kind === UiKind.StreamView ||
        n.kind === UiKind.PresenceBar ||
        n.kind === UiKind.RichText ||
        n.kind === UiKind.FileTree ||
        n.kind === UiKind.Image ||
        n.kind === UiKind.Video ||
        n.kind === UiKind.Audio
      ) {
        bindingSet.add(n.binding);
        if (n.kind === UiKind.RichText && n.binding.endsWith('/ops')) {
          bindingSet.add(n.binding.replace(/\/ops$/, '/text'));
        }
      }
    }
    const bindings = Array.from(bindingSet);

    const unsubs: Array<() => void> = [];
    let cancelled = false;

    for (const uri of bindings) {
      void client
        .subscribeStream(uri, (bytes) => {
          if (cancelled) return;
          const text = utf8Decode(bytes);
          setLiveValues((prev) => ({ ...prev, [uri]: text }));
          const num = parseFirstNumber(text);
          if (num !== null) {
            setHistory((prev) => {
              const arr = prev[uri] ? [...prev[uri], num] : [num];
              if (arr.length > 24) arr.shift();
              return { ...prev, [uri]: arr };
            });
          }
        })
        .then((unsub) => {
          if (cancelled) unsub();
          else unsubs.push(unsub);
        });
    }

    return () => {
      cancelled = true;
      for (const u of unsubs) u();
    };
  }, [client, tree]);

  const handleAction = async (binding: string, actionId: number) => {
    const targetPath =
      activeNode !== 'local' && binding.startsWith('/actions/')
        ? `/net/${activeNode}${binding}`
        : binding;
    const payload = inputValues[binding] || `action_id=${actionId}`;
    const res = await client.writePath(targetPath, payload);
    if (res.status === Status.Ok) {
      const ack = await client.readPath(targetPath);
      const msg = ack.status === Status.Ok ? utf8Decode(ack.data) : `Wrote ${res.written}B`;
      onNotify(`${targetPath} · ${msg}`);
    } else {
      onNotify(`Write rejected: ${statusName(res.status)}`);
    }
  };

  const renderNode = (node: UiNodeRecord): React.ReactNode => {
    const children = tree ? getChildren(tree, node.index) : [];
    const hasBorder = (node.flags & UiStyle.BORDER) !== 0;
    const isAccent = (node.flags & UiStyle.ACCENT) !== 0;
    const isFill = (node.flags & UiStyle.FILL) !== 0;
    const isMono = (node.flags & UiStyle.MONO) !== 0;

    switch (node.kind) {
      case UiKind.StackV:
        return (
          <div
            key={node.index}
            className={`sxui-stack-v ${hasBorder && node.index !== 0 ? 'sxui-box' : ''} ${isFill ? 'sxui-fill' : ''}`}
          >
            {node.label && node.index !== 0 && (
              <div className="sxui-section-title">
                <span>{node.label}</span>
              </div>
            )}
            {children.map(renderNode)}
          </div>
        );

      case UiKind.StackH:
        return (
          <div
            key={node.index}
            className={`sxui-stack-h ${hasBorder ? 'sxui-box' : ''} ${isFill ? 'sxui-fill' : ''}`}
          >
            {children.map(renderNode)}
          </div>
        );

      case UiKind.Grid:
        return (
          <div key={node.index} className="sxui-stack-v" style={{ gap: 10 }}>
            {node.label && <div className="sxui-section-title">{node.label}</div>}
            <div className="sxui-grid">{children.map(renderNode)}</div>
          </div>
        );

      case UiKind.Text:
        return (
          <div
            key={node.index}
            className={isMono ? 'mono' : undefined}
            style={{
              fontSize: isMono ? 12 : 14,
              color: isAccent ? 'var(--accent-blue)' : 'var(--text-secondary)',
              lineHeight: 1.55,
            }}
          >
            {node.label}
          </div>
        );

      case UiKind.Metric: {
        const val = liveValues[node.binding] ?? '—';
        const series = history[node.binding] ?? [];
        return (
          <div key={node.index} className="sxui-metric-card">
            <div className="sxui-metric-top">
              <span className="sxui-metric-label">{node.label}</span>
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: '50%',
                  background: isAccent ? 'var(--accent-blue)' : 'var(--accent-green)',
                  opacity: 0.85,
                }}
              />
            </div>
            <div className="sxui-metric-body">
              <div className="sxui-metric-value">{val}</div>
              <AreaSparkline values={series} accent={isAccent} />
            </div>
            <div className="sxui-metric-binding" title={node.binding}>
              {node.binding}
            </div>
          </div>
        );
      }

      case UiKind.Input:
        return (
          <input
            key={node.index}
            className="glass-input"
            style={{ flex: '1 1 240px', maxWidth: 420 }}
            placeholder={node.label}
            value={inputValues[node.binding] ?? ''}
            onChange={(e) =>
              setInputValues((prev) => ({ ...prev, [node.binding]: e.target.value }))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                void handleAction(node.binding, node.actionId);
              }
            }}
          />
        );

      case UiKind.Button:
        return (
          <button
            key={node.index}
            type="button"
            className={`pill-btn ${isAccent ? 'pill-btn-primary' : ''}`}
            onClick={() => void handleAction(node.binding, node.actionId)}
          >
            <Play size={12} />
            <span>{node.label}</span>
          </button>
        );

      case UiKind.StreamView: {
        const content = liveValues[node.binding] ?? 'Waiting for live stream…';
        return (
          <div key={node.index} className="sxui-stream-card">
            <div className="sxui-stream-head">
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <span className="live-dot gateway" />
                <span style={{ fontWeight: 500, color: 'var(--text-primary)' }}>
                  {node.label || 'Live Stream'}
                </span>
              </div>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                {node.binding}
              </span>
            </div>
            <div className="sxui-stream-body">{content}</div>
          </div>
        );
      }

      case UiKind.Canvas3D:
        return (
          <MeshTopologyCanvas
            key={node.index}
            title={node.label}
            onNavigateNode={onNavigateUri}
          />
        );

      case UiKind.List:
        return (
          <div key={node.index} className="sxui-stack-v" style={{ gap: 10 }}>
            {node.label && <div className="sxui-section-title">{node.label}</div>}
            <div className="sxui-list-group">{children.map(renderNode)}</div>
          </div>
        );

      case UiKind.Link:
        return (
          <button
            key={node.index}
            type="button"
            className="sxui-link-row"
            onClick={() => onNavigateUri(node.binding)}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 11, minWidth: 0 }}>
              <span
                style={{
                  width: 28,
                  height: 28,
                  borderRadius: 8,
                  background: isAccent ? 'var(--accent-blue-soft)' : 'var(--glass-pill)',
                  color: isAccent ? 'var(--accent-blue)' : 'var(--text-secondary)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  flexShrink: 0,
                }}
              >
                <Cpu size={14} />
              </span>
              <span
                className={isMono ? 'mono' : undefined}
                style={{ fontSize: 13.5, fontWeight: 500, color: 'var(--text-primary)' }}
              >
                {node.label}
              </span>
            </div>
            <span className="badge badge-blue mono" style={{ fontSize: 11 }}>
              {node.binding}
              <ArrowUpRight size={11} />
            </span>
          </button>
        );

      case UiKind.PresenceBar:
        return (
          <PresenceBarNode
            key={node.index}
            node={node}
            rawValue={liveValues[node.binding]}
          />
        );

      case UiKind.RichText: {
        const textBinding = node.binding.endsWith('/ops')
          ? node.binding.replace(/\/ops$/, '/text')
          : node.binding;
        return (
          <RichTextNode
            key={node.index}
            node={node}
            client={client}
            activeNode={activeNode}
            liveText={liveValues[textBinding] ?? liveValues[node.binding]}
            onNavigateUri={onNavigateUri}
            onNotify={onNotify}
          />
        );
      }

      case UiKind.FileTree:
        return (
          <FileTreeNode
            key={node.index}
            node={node}
            client={client}
            activeNode={activeNode}
            rawValue={liveValues[node.binding]}
            onNavigateUri={onNavigateUri}
            onNotify={onNotify}
          />
        );

      case UiKind.Image:
      case UiKind.Video:
      case UiKind.Audio:
        return (
          <MediaNode
            key={node.index}
            node={node}
            client={client}
            onNavigateUri={onNavigateUri}
          />
        );

      case UiKind.WasmApp:
        return (
          <WasmAppNode
            key={node.index}
            node={node}
            client={client}
            activeNode={activeNode}
            onNavigateUri={onNavigateUri}
            onNotify={onNotify}
          />
        );

      default:
        return null;
    }
  };

  const rootTitle =
    tree?.nodes[tree.header.rootIndex]?.label ||
    (activePath === '/' ? `${activeNode}` : `${activeNode}${activePath}`);

  return (
    <div className="stage-scroll">
      <div className="stage-container">
        {/* Serene Apple-style Page Header */}
        <div className="page-header">
          <div>
            <h1 className="page-title">{rootTitle}</h1>
            <div className="page-subtitle">
              <span className="mono" style={{ fontSize: 12 }}>
                {uiPath}
              </span>
              {tree && frameMeta && (
                <>
                  <span style={{ opacity: 0.35 }}>·</span>
                  <span className="tabular">
                    {tree.byteLength} B · {tree.header.nodeCount} nodes · {frameMeta.rttMs.toFixed(2)} ms
                  </span>
                </>
              )}
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              type="button"
              className={`pill-btn pill-btn-sm ${showRawSxui ? 'pill-btn-primary' : ''}`}
              onClick={() => setShowRawSxui((v) => !v)}
            >
              <Binary size={13} />
              <span>{showRawSxui ? 'Hide Binary' : 'Inspect SXUI'}</span>
            </button>
            <button
              type="button"
              className="pill-btn pill-btn-sm"
              onClick={() => setLocalReload((n) => n + 1)}
            >
              <RotateCw size={12} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {error && (
          <div
            className="glass-card"
            style={{
              borderColor: 'var(--accent-rose-border)',
              background: 'var(--accent-rose-soft)',
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              padding: '14px 18px',
            }}
          >
            <AlertTriangle size={16} style={{ color: 'var(--accent-rose)', flexShrink: 0 }} />
            <span className="mono" style={{ color: 'var(--accent-rose)', fontSize: 12.5 }}>
              {error}
            </span>
          </div>
        )}

        {showRawSxui && tree && (
          <div className="glass-card">
            <div className="card-header">
              <span className="card-title">
                <Binary size={15} style={{ color: 'var(--accent-blue)' }} />
                SXUI Binary Scene Graph
              </span>
              <span className="badge badge-blue mono">
                {tree.nodes.length} nodes · {tree.byteLength} B
              </span>
            </div>
            <div className="two-col-grid">
              <div style={{ maxHeight: 260, overflowY: 'auto' }}>
                <table className="clean-table mono" style={{ fontSize: 11.5 }}>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Kind</th>
                      <th>Parent</th>
                      <th>Label</th>
                      <th>Binding</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tree.nodes.map((n) => (
                      <tr key={n.index}>
                        <td style={{ color: 'var(--text-tertiary)' }}>{n.index}</td>
                        <td style={{ color: 'var(--accent-blue)' }}>{UI_KIND_NAMES[n.kind]}</td>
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
              <div className="code-well" style={{ maxHeight: 260, whiteSpace: 'pre' }}>
                {formatHexDump(tree.rawBytes)}
              </div>
            </div>
          </div>
        )}

        {tree && tree.nodes[tree.header.rootIndex] && renderNode(tree.nodes[tree.header.rootIndex])}
      </div>
    </div>
  );
};
