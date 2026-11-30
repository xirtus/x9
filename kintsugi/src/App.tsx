import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Compass,
  Database,
  FileCode2,
  FileText,
  FolderTree,
  HardDrive,
  Shield,
  Sparkles,
  Table2,
} from 'lucide-react';
import { CapabilityInspector } from './components/CapabilityInspector';
import { CommandPalette } from './components/CommandPalette';
import { NamespaceExplorer } from './components/NamespaceExplorer';
import { SwarmBlobManager } from './components/SwarmBlobManager';
import { SxpUiViewport } from './components/SxpUiViewport';
import { TopNavBar } from './components/TopNavBar';
import { WireInspectorDrawer } from './components/WireInspectorDrawer';
import {
  CapToken,
  capTokenFromBase64Url,
  capTokenToUri,
  parseSxpUri,
} from './sxp/cap';
import { liveUriToNamespacePath, SxpClient } from './sxp/client';
import { Status, utf8Decode } from './sxp/wire';

type ViewSpace = 'ui' | 'namespace' | 'cap' | 'swarm';
type ThemeMode = 'dark' | 'light';

interface PinnedNode {
  id: string;
  label: string;
  role: string;
  uri: string;
  dotColor: string;
}

interface TabState {
  id: string;
  title: string;
  uri: string;
  space: ViewSpace;
  activeNode: string;
  activePath: string;
  nsPath: string;
  targetHashUri?: string;
  inspectedCap: CapToken | null;
  history: string[];
  historyIndex: number;
}

const PINNED_NODES: PinnedNode[] = [
  {
    id: 'local',
    label: 'macbook-m5',
    role: 'local · control',
    uri: 'xp://local',
    dotColor: 'var(--accent-blue)',
  },
  {
    id: 'beau-5090',
    label: 'beau-5090',
    role: 'RTX 5090 · 32GB',
    uri: 'xp://beau-5090',
    dotColor: 'var(--accent-green)',
  },
  {
    id: 'zimacube',
    label: 'zimacube',
    role: 'BLAKE3 Vault',
    uri: 'xp://zimacube',
    dotColor: 'var(--accent-amber)',
  },
];

const APP_TITLES: Record<string, string> = {
  '/metaspace/xirtus': 'Xirtus Metaspace',
  '/drive': 'P2P Drive',
  '/docs/manifesto': 'Manifesto',
  '/apps/wasm': 'WASM Shader',
  '/sheets/nicholas-estate-strategies': 'Spread Eagle',
  '/docs/assuit': 'Assuit Doc',
};

function deriveTabTitle(
  space: ViewSpace,
  activeNode: string,
  activePath: string,
  nsPath: string,
): string {
  if (space === 'namespace') {
    const clean = nsPath.replace(/^\/+/, '');
    return clean ? `ns · ${clean.split('/').slice(-1)[0]}` : 'Namespace';
  }
  if (space === 'cap') return 'Trust & PKU';
  if (space === 'swarm') return 'Swarm Vault';

  if (activeNode === 'local' && APP_TITLES[activePath]) {
    return APP_TITLES[activePath];
  }
  const pinned = PINNED_NODES.find((n) => n.id === activeNode);
  const nodeLabel = pinned ? pinned.label : activeNode;
  if (activePath && activePath !== '/') {
    const leaf = activePath.replace(/\/+$/, '').split('/').pop();
    return leaf ? `${nodeLabel} · ${leaf}` : nodeLabel;
  }
  return nodeLabel;
}

let tabCounter = 1;
function createTab(initialUri = 'xp://local'): TabState {
  const id = `tab-${tabCounter++}`;
  const parsed = parseSxpUri(initialUri);

  if (!('error' in parsed)) {
    if (parsed.scheme === 'xp') {
      return {
        id,
        title: deriveTabTitle('ui', parsed.node, parsed.path, '/telemetry/summary'),
        uri: initialUri,
        space: 'ui',
        activeNode: parsed.node,
        activePath: parsed.path,
        nsPath: '/telemetry/summary',
        inspectedCap: null,
        history: [initialUri],
        historyIndex: 0,
      };
    }
    if (parsed.scheme === 'live') {
      const ns = liveUriToNamespacePath(initialUri);
      return {
        id,
        title: deriveTabTitle('namespace', 'local', '/', ns),
        uri: initialUri,
        space: 'namespace',
        activeNode: 'local',
        activePath: '/',
        nsPath: ns,
        inspectedCap: null,
        history: [initialUri],
        historyIndex: 0,
      };
    }
    if (parsed.scheme === 'hash') {
      return {
        id,
        title: 'Swarm Vault',
        uri: initialUri,
        space: 'swarm',
        activeNode: 'local',
        activePath: '/',
        nsPath: '/telemetry/summary',
        targetHashUri: initialUri,
        inspectedCap: null,
        history: [initialUri],
        historyIndex: 0,
      };
    }
    if (parsed.scheme === 'cap') {
      return {
        id,
        title: 'Trust & PKU',
        uri: initialUri,
        space: 'cap',
        activeNode: 'local',
        activePath: '/',
        nsPath: '/telemetry/summary',
        inspectedCap: capTokenFromBase64Url(parsed.token),
        history: [initialUri],
        historyIndex: 0,
      };
    }
  }

  return {
    id,
    title: 'macbook-m5',
    uri: 'xp://local',
    space: 'ui',
    activeNode: 'local',
    activePath: '/',
    nsPath: '/telemetry/summary',
    inspectedCap: null,
    history: ['xp://local'],
    historyIndex: 0,
  };
}

/**
 * Parse `/net/peers` from either `lugosid` (newline-separated peer names)
 * or JSON array/object formats cleanly.
 */
function parseNetPeers(bytes: Uint8Array): string[] {
  const raw = utf8Decode(bytes).trim();
  if (!raw) return [];

  const names = new Set<string>();
  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.peers)
          ? parsed.peers
          : [];
      for (const entry of list) {
        const candidate =
          typeof entry === 'string'
            ? entry
            : entry?.id || entry?.name || entry?.node || entry?.hostname;
        if (typeof candidate === 'string') {
          const clean = candidate.trim().replace(/^\/?net\//, '');
          if (clean && clean !== 'local' && clean !== 'peers') {
            names.add(clean);
          }
        }
      }
      return Array.from(names).sort();
    } catch {
      // fall through to newline parser
    }
  }

  for (const line of raw.split(/\r?\n/)) {
    const clean = line.trim().replace(/^\/?net\//, '');
    if (clean && !clean.startsWith('#') && clean !== 'local' && clean !== 'peers') {
      names.add(clean);
    }
  }
  return Array.from(names).sort();
}

export const App: React.FC = () => {
  const clientRef = useRef<SxpClient | null>(null);
  if (!clientRef.current) {
    clientRef.current = new SxpClient();
  }
  const client = clientRef.current;

  const [, setTick] = useState(0);
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = typeof window !== 'undefined' ? window.localStorage.getItem('lugosi-theme') : null;
    return saved === 'light' ? 'light' : 'dark';
  });
  const [sidebarOpen, setSidebarOpen] = useState(true);

  const [tabs, setTabs] = useState<TabState[]>(() => [createTab('xp://local')]);
  const [activeTabId, setActiveTabId] = useState<string>(() => tabs[0].id);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [discoveredPeers, setDiscoveredPeers] = useState<string[]>([]);
  const [wireOpen, setWireOpen] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0],
    [tabs, activeTabId],
  );

  // Sync theme to <html data-theme="...">
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem('lugosi-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    const unsub = client.subscribeState(() => setTick((t) => t + 1));
    client.connect();
    return () => {
      unsub();
      client.simulator.stopStreaming();
    };
  }, [client]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 3200);
  }, []);

  const metrics = client.getMetrics();
  const wireLog = client.getWireLog();
  const blobs = client.listSwarmBlobs();

  // Live `/net/peers` auto-discovery when connected to a live `lugosid` gateway
  useEffect(() => {
    if (metrics.mode !== 'gateway') {
      setDiscoveredPeers([]);
      return;
    }

    let cancelled = false;

    const pollPeers = async () => {
      try {
        const res = await client.readPath('/net/peers');
        if (cancelled) return;
        if (res.status === Status.Ok) {
          const nextPeers = parseNetPeers(res.data);
          setDiscoveredPeers((prev) => {
            if (
              prev.length === nextPeers.length &&
              prev.every((p, idx) => p === nextPeers[idx])
            ) {
              return prev;
            }
            return nextPeers;
          });
        }
      } catch {
        // ignore transient gateway read errors
      }
    };

    void pollPeers();
    const interval = setInterval(() => {
      void pollPeers();
    }, 5000);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [client, metrics.mode]);

  const sampleHashUri = useMemo(
    () => (blobs[0] ? `hash://blake3:${blobs[0].digestHex}` : 'hash://blake3:' + '0'.repeat(64)),
    [blobs],
  );
  const sampleCapUri = useMemo(() => capTokenToUri(client.getActiveCap()), [metrics.pkuDomain, client]);

  const handleNewTab = useCallback((initialUri = 'xp://local') => {
    const next = createTab(initialUri);
    setTabs((prev) => [...prev, next]);
    setActiveTabId(next.id);
  }, []);

  const handleCloseTab = useCallback(
    (tabId: string) => {
      setTabs((prev) => {
        if (prev.length <= 1) return prev;
        const idx = prev.findIndex((t) => t.id === tabId);
        if (idx === -1) return prev;
        const nextTabs = prev.filter((t) => t.id !== tabId);
        if (tabId === activeTabId) {
          const fallback = nextTabs[Math.max(0, idx - 1)] ?? nextTabs[0];
          setActiveTabId(fallback.id);
        }
        return nextTabs;
      });
    },
    [activeTabId],
  );

  // Global keyboard shortcuts: ⌘K (Spotlight), ⌘T (New Tab), ⌘W (Close Tab), ⌘\ (Sidebar)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return;
      const key = e.key.toLowerCase();

      if (key === 'k') {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      } else if (key === '\\') {
        e.preventDefault();
        setSidebarOpen((o) => !o);
      } else if (key === 't') {
        e.preventDefault();
        handleNewTab();
      } else if (key === 'w' && tabs.length > 1) {
        e.preventDefault();
        handleCloseTab(activeTabId);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleNewTab, handleCloseTab, activeTabId, tabs.length]);

  const applyUri = useCallback(
    (rawUri: string, pushToHistory: boolean, explicitHistoryIndex?: number) => {
      const parsed = parseSxpUri(rawUri);
      if ('error' in parsed) {
        notify(parsed.error);
        return;
      }

      if (parsed.scheme === 'cap') {
        const decoded = capTokenFromBase64Url(parsed.token);
        notify(
          decoded
            ? `Decoded CapToken (${decoded.pathPrefix} · PKU D${decoded.pkuDomain})`
            : `Inspecting session CapToken (${parsed.authority})`,
        );
      }

      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.id !== activeTab.id) return tab;

          let nextHistory = tab.history;
          let nextHistoryIndex =
            explicitHistoryIndex !== undefined ? explicitHistoryIndex : tab.historyIndex;

          if (pushToHistory) {
            const sliced = tab.history.slice(0, tab.historyIndex + 1);
            if (sliced[sliced.length - 1] !== rawUri) {
              sliced.push(rawUri);
            }
            nextHistory = sliced;
            nextHistoryIndex = sliced.length - 1;
          }

          let nextSpace: ViewSpace = tab.space;
          let nextNode = tab.activeNode;
          let nextPath = tab.activePath;
          let nextNsPath = tab.nsPath;
          let nextTargetHashUri = tab.targetHashUri;
          let nextInspectedCap = tab.inspectedCap;

          switch (parsed.scheme) {
            case 'xp':
              nextNode = parsed.node;
              nextPath = parsed.path;
              nextSpace = 'ui';
              break;
            case 'live':
              nextNsPath = liveUriToNamespacePath(rawUri);
              nextSpace = 'namespace';
              break;
            case 'hash':
              nextTargetHashUri = rawUri;
              nextSpace = 'swarm';
              break;
            case 'cap':
              nextInspectedCap = capTokenFromBase64Url(parsed.token);
              nextSpace = 'cap';
              break;
          }

          return {
            ...tab,
            uri: rawUri,
            space: nextSpace,
            activeNode: nextNode,
            activePath: nextPath,
            nsPath: nextNsPath,
            targetHashUri: nextTargetHashUri,
            inspectedCap: nextInspectedCap,
            history: nextHistory,
            historyIndex: nextHistoryIndex,
            title: deriveTabTitle(nextSpace, nextNode, nextPath, nextNsPath),
          };
        }),
      );
    },
    [activeTab.id, notify],
  );

  const handleNavigateUri = useCallback(
    (rawUri: string) => applyUri(rawUri, true),
    [applyUri],
  );

  const handleBack = useCallback(() => {
    if (activeTab.historyIndex <= 0) return;
    const targetIdx = activeTab.historyIndex - 1;
    applyUri(activeTab.history[targetIdx], false, targetIdx);
  }, [activeTab.history, activeTab.historyIndex, applyUri]);

  const handleForward = useCallback(() => {
    if (activeTab.historyIndex >= activeTab.history.length - 1) return;
    const targetIdx = activeTab.historyIndex + 1;
    applyUri(activeTab.history[targetIdx], false, targetIdx);
  }, [activeTab.history, activeTab.historyIndex, applyUri]);

  const switchSpace = useCallback(
    (space: ViewSpace) => {
      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.id !== activeTab.id) return tab;
          let nextUri = tab.uri;
          let nextInspectedCap = tab.inspectedCap;

          if (space === 'ui') {
            nextUri = `xp://${tab.activeNode}${tab.activePath === '/' ? '' : tab.activePath}`;
          } else if (space === 'namespace') {
            nextUri = `live://local${tab.nsPath}`;
          } else if (space === 'cap') {
            nextInspectedCap = null;
            nextUri = sampleCapUri;
          } else if (space === 'swarm') {
            nextUri = tab.targetHashUri || sampleHashUri;
          }

          return {
            ...tab,
            space,
            uri: nextUri,
            inspectedCap: nextInspectedCap,
            title: deriveTabTitle(space, tab.activeNode, tab.activePath, tab.nsPath),
          };
        }),
      );
    },
    [activeTab.id, sampleCapUri, sampleHashUri],
  );

  // Newly discovered LAN/WAN peers not already listed in PINNED_NODES
  const pinnedIds = useMemo(() => new Set(PINNED_NODES.map((n) => n.id.toLowerCase())), []);
  const livePeerSet = useMemo(
    () => new Set(discoveredPeers.map((p) => p.toLowerCase())),
    [discoveredPeers],
  );
  const extraDiscoveredPeers = useMemo(
    () => discoveredPeers.filter((p) => !pinnedIds.has(p.toLowerCase())),
    [discoveredPeers, pinnedIds],
  );

  const {
    space: activeSpace,
    uri: currentUri,
    activeNode,
    activePath,
    nsPath,
    targetHashUri,
    inspectedCap,
    history,
    historyIndex,
  } = activeTab;

  return (
    <>
      {/* Subtle slow-breathing spatial aura behind frosted glass */}
      <div className="ambient-backdrop" aria-hidden="true">
        <div className="ambient-orb ambient-orb-1" />
        <div className="ambient-orb ambient-orb-2" />
        <div className="ambient-orb ambient-orb-3" />
      </div>

      <div className="app-shell">
        <TopNavBar
          currentUri={currentUri}
          metrics={metrics}
          sampleHashUri={sampleHashUri}
          sampleCapUri={sampleCapUri}
          theme={theme}
          sidebarOpen={sidebarOpen}
          wireOpen={wireOpen}
          wireCount={wireLog.length}
          canGoBack={historyIndex > 0}
          canGoForward={historyIndex < history.length - 1}
          tabs={tabs}
          activeTabId={activeTab.id}
          discoveredPeers={discoveredPeers}
          onSelectTab={setActiveTabId}
          onNewTab={() => handleNewTab()}
          onCloseTab={handleCloseTab}
          onOpenCommandPalette={() => setPaletteOpen(true)}
          onToggleSidebar={() => setSidebarOpen((o) => !o)}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          onToggleWire={() => setWireOpen((o) => !o)}
          onBack={handleBack}
          onForward={handleForward}
          onReload={() => setReloadKey((k) => k + 1)}
          onNavigate={handleNavigateUri}
          onReconnect={() => {
            notify(`Probing SXP9 gateway ${metrics.gatewayUrl}…`);
            client.connect();
          }}
        />

        <div className="app-workspace">
          {/* Collapsible Vibrancy Sidebar (236px) */}
          <aside className={`vibrancy-sidebar ${sidebarOpen ? '' : 'collapsed'}`}>
            <div className="sidebar-sections">
              {/* Primary 4 Spaces */}
              <div>
                <div className="sidebar-group-label">Spaces</div>
                <nav className="sidebar-list">
                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' ? 'active' : ''}`}
                    onClick={() => switchSpace('ui')}
                  >
                    <span className="sidebar-item-icon space-ui">
                      <Compass size={14} />
                    </span>
                    <span>Browse</span>
                    <span className="sidebar-item-meta">xp://</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'namespace' ? 'active' : ''}`}
                    onClick={() => switchSpace('namespace')}
                  >
                    <span className="sidebar-item-icon space-namespace">
                      <FolderTree size={14} />
                    </span>
                    <span>Namespace</span>
                    <span className="sidebar-item-meta">live://</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'cap' ? 'active' : ''}`}
                    onClick={() => switchSpace('cap')}
                  >
                    <span className="sidebar-item-icon space-cap">
                      <Shield size={14} />
                    </span>
                    <span>Trust</span>
                    <span className="sidebar-item-meta">cap://</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'swarm' ? 'active' : ''}`}
                    onClick={() => switchSpace('swarm')}
                  >
                    <span className="sidebar-item-icon space-swarm">
                      <Database size={14} />
                    </span>
                    <span>Swarm</span>
                    <span className="sidebar-item-meta">hash://</span>
                  </button>
                </nav>
              </div>

              {/* Pinned Mesh Nodes */}
              <div>
                <div className="sidebar-group-label">Pinned Nodes</div>
                <div className="sidebar-list">
                  {PINNED_NODES.map((node) => {
                    const isSelected =
                      activeSpace === 'ui' && activeNode === node.id && activePath === '/';
                    const isLive = livePeerSet.has(node.id.toLowerCase());
                    return (
                      <button
                        key={node.id}
                        type="button"
                        className={`sidebar-item ${isSelected ? 'active' : ''}`}
                        onClick={() => handleNavigateUri(node.uri)}
                      >
                        <span
                          className="node-dot"
                          style={{
                            background: isLive ? '#10b981' : node.dotColor,
                            boxShadow: `0 0 8px ${isLive ? '#10b981' : node.dotColor}`,
                          }}
                        />
                        <span className="sidebar-node-info">
                          <span className="sidebar-node-name">{node.label}</span>
                          <span className="sidebar-node-role">
                            {isLive ? `${node.role} · live` : node.role}
                          </span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Live Auto-Discovered LAN/WAN Peers from /net/peers */}
              {extraDiscoveredPeers.length > 0 && (
                <div>
                  <div className="sidebar-group-label sidebar-group-label-row">
                    <span>Discovered Peers</span>
                    <span className="sidebar-live-count">{extraDiscoveredPeers.length}</span>
                  </div>
                  <div className="sidebar-list">
                    {extraDiscoveredPeers.map((peer) => {
                      const isSelected =
                        activeSpace === 'ui' && activeNode === peer && activePath === '/';
                      return (
                        <button
                          key={peer}
                          type="button"
                          className={`sidebar-item ${isSelected ? 'active' : ''}`}
                          onClick={() => handleNavigateUri(`xp://${peer}`)}
                          title={`Navigate to xp://${peer} (/net/${peer}/ui/index)`}
                        >
                          <span className="node-dot node-dot-emerald" />
                          <span className="sidebar-node-info">
                            <span className="sidebar-node-name">{peer}</span>
                            <span className="sidebar-node-role">/net/{peer}</span>
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Native SXP Apps */}
              <div>
                <div className="sidebar-group-label">Applications</div>
                <div className="sidebar-list">
                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/metaspace/xirtus' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/metaspace/xirtus')}
                  >
                    <span className="sidebar-item-icon">
                      <Sparkles size={13} />
                    </span>
                    <span>Xirtus Metaspace</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/drive' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/drive')}
                  >
                    <span className="sidebar-item-icon">
                      <HardDrive size={13} />
                    </span>
                    <span>P2P Drive</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/docs/manifesto' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/docs/manifesto')}
                  >
                    <span className="sidebar-item-icon">
                      <FileText size={13} />
                    </span>
                    <span>Manifesto</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/apps/wasm' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/apps/wasm')}
                  >
                    <span className="sidebar-item-icon">
                      <Box size={13} />
                    </span>
                    <span>WASM Shader</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/sheets/nicholas-estate-strategies' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/sheets/nicholas-estate-strategies')}
                  >
                    <span className="sidebar-item-icon">
                      <Table2 size={13} />
                    </span>
                    <span>Spread Eagle</span>
                  </button>

                  <button
                    type="button"
                    className={`sidebar-item ${activeSpace === 'ui' && activeNode === 'local' && activePath === '/docs/assuit' ? 'active' : ''}`}
                    onClick={() => handleNavigateUri('xp://local/docs/assuit')}
                  >
                    <span className="sidebar-item-icon">
                      <FileCode2 size={13} />
                    </span>
                    <span>Assuit Doc</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Quiet Session Summary Footer */}
            <div className="sidebar-footer">
              <div className="sidebar-stat-row" style={{ marginBottom: 4 }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--text-primary)', fontWeight: 600, letterSpacing: '-0.015em' }}>
                  <span className="kintsugi-dot" />
                  Kintsugi
                </span>
                <strong style={{ color: 'var(--accent-gold)', fontWeight: 500 }}>xp://</strong>
              </div>
              <div className="sidebar-stat-row">
                <span>Isolation</span>
                <strong>PKU D{metrics.pkuDomain}</strong>
              </div>
              <div className="sidebar-stat-row">
                <span>Latency</span>
                <strong>{metrics.lastRttMs.toFixed(2)} ms</strong>
              </div>
              <div className="sidebar-stat-row">
                <span>Wire Transfer</span>
                <strong>{(metrics.totalBytesTransferred / 1024).toFixed(1)} KiB</strong>
              </div>
            </div>
          </aside>

          {/* Main Liquid Glass Viewport */}
          <main className="main-stage">
            {activeSpace === 'ui' && (
              <SxpUiViewport
                key={activeTab.id}
                client={client}
                activeNode={activeNode}
                activePath={activePath}
                reloadKey={reloadKey}
                onNavigateUri={handleNavigateUri}
                onNotify={notify}
              />
            )}

            {activeSpace === 'namespace' && (
              <NamespaceExplorer
                key={activeTab.id}
                client={client}
                initialPath={nsPath}
                reloadKey={reloadKey}
                onNotify={notify}
              />
            )}

            {activeSpace === 'cap' && (
              <CapabilityInspector
                key={activeTab.id}
                client={client}
                inspectedCap={inspectedCap}
                onNotify={notify}
              />
            )}

            {activeSpace === 'swarm' && (
              <SwarmBlobManager
                key={activeTab.id}
                client={client}
                initialHashUri={targetHashUri}
                onNotify={notify}
              />
            )}
          </main>
        </div>

        {/* ⌘K Spotlight Command Palette */}
        <CommandPalette
          open={paletteOpen}
          theme={theme}
          wireOpen={wireOpen}
          pinnedNodes={PINNED_NODES}
          discoveredPeers={discoveredPeers}
          blobs={blobs}
          onClose={() => setPaletteOpen(false)}
          onNavigate={handleNavigateUri}
          onSwitchSpace={switchSpace}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          onToggleWire={() => setWireOpen((o) => !o)}
          onNewTab={() => handleNewTab()}
        />

        {/* Tucked-Away Frosted Wire Inspector Sheet */}
        {wireOpen && (
          <WireInspectorDrawer
            entries={wireLog}
            metrics={metrics}
            onClose={() => setWireOpen(false)}
          />
        )}

        {/* Tactile Floating Pill Toast */}
        {toast && <div className="toast-pill">{toast}</div>}
      </div>
    </>
  );
};
