import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Compass,
  CornerDownLeft,
  Database,
  FileCode2,
  FileText,
  FolderTree,
  HardDrive,
  Moon,
  Plus,
  Radio,
  Search,
  Server,
  Shield,
  Sparkles,
  Sun,
  Table2,
  Wifi,
} from 'lucide-react';
import { SwarmBlobMeta } from '../sxp/simulator';

export interface PaletteNode {
  id: string;
  label: string;
  role: string;
  uri: string;
  dotColor: string;
  isLivePeer?: boolean;
}

export interface CommandPaletteProps {
  open: boolean;
  theme: 'dark' | 'light';
  wireOpen: boolean;
  pinnedNodes: PaletteNode[];
  discoveredPeers: string[];
  blobs: SwarmBlobMeta[];
  onClose: () => void;
  onNavigate: (uri: string) => void;
  onSwitchSpace: (space: 'ui' | 'namespace' | 'cap' | 'swarm') => void;
  onToggleTheme: () => void;
  onToggleWire: () => void;
  onNewTab: () => void;
}

type ItemCategory = 'Direct URI' | 'Mesh Nodes' | 'Native XP Apps' | 'Quick Spaces & Actions' | 'Swarm Blobs';

interface PaletteItem {
  id: string;
  title: string;
  subtitle: string;
  category: ItemCategory;
  keywords: string;
  badge?: string;
  badgeVariant?: 'xp' | 'live' | 'hash' | 'cap' | 'gold' | 'emerald';
  dotColor?: string;
  icon?: React.ReactNode;
  run: () => void;
}

/**
 * Lightweight fuzzy scorer:
 * - Exact prefix match: highest score
 * - Substring match: high score
 * - Ordered character subsequence match: medium score
 * Returns -1 if no match.
 */
function fuzzyScore(query: string, target: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const t = target.toLowerCase();

  if (t === q) return 1000;
  if (t.startsWith(q)) return 800 - t.length * 0.05;

  const idx = t.indexOf(q);
  if (idx !== -1) {
    // Boost matches right after word boundaries
    const boundaryBonus = idx === 0 || /[\s/:\-_.]/.test(t[idx - 1]) ? 120 : 0;
    return 500 + boundaryBonus - idx * 0.5;
  }

  // Subsequence match
  let qi = 0;
  let score = 0;
  let consecutive = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      qi++;
      consecutive++;
      score += 10 + consecutive * 4;
      if (ti === 0 || /[\s/:\-_.]/.test(t[ti - 1])) {
        score += 12;
      }
    } else {
      consecutive = 0;
    }
  }
  return qi === q.length ? score : -1;
}

const URI_SCHEMES = ['xp://', 'live://', 'hash://', 'cap://', 'x9://', 'sex://'];

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  theme,
  wireOpen,
  pinnedNodes,
  discoveredPeers,
  blobs,
  onClose,
  onNavigate,
  onSwitchSpace,
  onToggleTheme,
  onToggleWire,
  onNewTab,
}) => {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
      requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
    }
  }, [open]);

  const allItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [];

    // 1. Pinned & live auto-discovered Mesh Nodes
    const pinnedIds = new Set(pinnedNodes.map((n) => n.id.toLowerCase()));
    const livePeerSet = new Set(discoveredPeers.map((p) => p.toLowerCase()));

    for (const node of pinnedNodes) {
      const isLive = livePeerSet.has(node.id.toLowerCase());
      items.push({
        id: `node-${node.id}`,
        title: node.label,
        subtitle: `${node.uri} · ${node.role}`,
        category: 'Mesh Nodes',
        keywords: `${node.id} ${node.label} ${node.uri} ${node.role} node mesh`,
        badge: isLive ? 'live' : 'xp://',
        badgeVariant: isLive ? 'emerald' : 'xp',
        dotColor: isLive ? '#10b981' : node.dotColor,
        run: () => onNavigate(node.uri),
      });
    }

    for (const peer of discoveredPeers) {
      if (pinnedIds.has(peer.toLowerCase())) continue;
      const uri = `xp://${peer}`;
      items.push({
        id: `peer-${peer}`,
        title: peer,
        subtitle: `${uri} · Auto-discovered /net/peers`,
        category: 'Mesh Nodes',
        keywords: `${peer} ${uri} net peers lan wan mesh discovered live`,
        badge: 'live peer',
        badgeVariant: 'emerald',
        dotColor: '#10b981',
        icon: <Wifi size={14} />,
        run: () => onNavigate(uri),
      });
    }

    // 2. Native XP Apps
    items.push(
      {
        id: 'app-xirtus',
        title: 'Xirtus Metaspace',
        subtitle: 'xp://local/metaspace/xirtus',
        category: 'Native XP Apps',
        keywords: 'xirtus metaspace social spatial presence app xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <Sparkles size={14} />,
        run: () => onNavigate('xp://local/metaspace/xirtus'),
      },
      {
        id: 'app-drive',
        title: 'P2P Drive',
        subtitle: 'xp://local/drive',
        category: 'Native XP Apps',
        keywords: 'p2p drive files storage vault sync app xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <HardDrive size={14} />,
        run: () => onNavigate('xp://local/drive'),
      },
      {
        id: 'app-manifesto',
        title: 'Manifesto',
        subtitle: 'xp://local/docs/manifesto',
        category: 'Native XP Apps',
        keywords: 'manifesto docs collaborative document markdown crdt xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <FileText size={14} />,
        run: () => onNavigate('xp://local/docs/manifesto'),
      },
      {
        id: 'app-wasm',
        title: 'WASM Shader',
        subtitle: 'xp://local/apps/wasm',
        category: 'Native XP Apps',
        keywords: 'wasm shader webassembly sandbox compute fuel app xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <Box size={14} />,
        run: () => onNavigate('xp://local/apps/wasm'),
      },
      {
        id: 'app-sheets',
        title: 'Spread Eagle',
        subtitle: 'xp://local/sheets/nicholas-estate-strategies',
        category: 'Native XP Apps',
        keywords: 'spread eagle spreadsheet sheet finance nicholas estate xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <Table2 size={14} />,
        run: () => onNavigate('xp://local/sheets/nicholas-estate-strategies'),
      },
      {
        id: 'app-assuit',
        title: 'Assuit Doc',
        subtitle: 'xp://local/docs/assuit',
        category: 'Native XP Apps',
        keywords: 'assuit doc local html document xp',
        badge: 'xp://',
        badgeVariant: 'xp',
        icon: <FileCode2 size={14} />,
        run: () => onNavigate('xp://local/docs/assuit'),
      },
    );

    // 3. Quick Spaces & Actions
    items.push(
      {
        id: 'space-namespace',
        title: 'Namespace Finder',
        subtitle: 'Browse Plan 9 / SXP live namespace tree',
        category: 'Quick Spaces & Actions',
        keywords: 'namespace finder live tree files plan9 9p telemetry',
        badge: 'live://',
        badgeVariant: 'live',
        icon: <FolderTree size={14} />,
        run: () => onSwitchSpace('namespace'),
      },
      {
        id: 'space-cap',
        title: 'Trust & PKU',
        subtitle: 'Inspect Ed25519 CapTokens & hardware PKU domains',
        category: 'Quick Spaces & Actions',
        keywords: 'trust pku cap capability token ed25519 security isolation',
        badge: 'cap://',
        badgeVariant: 'cap',
        icon: <Shield size={14} />,
        run: () => onSwitchSpace('cap'),
      },
      {
        id: 'space-swarm',
        title: 'Swarm Vault',
        subtitle: 'Content-addressed BLAKE3-256 blob store & pinning',
        category: 'Quick Spaces & Actions',
        keywords: 'swarm vault hash blake3 blobs chunks p2p storage',
        badge: 'hash://',
        badgeVariant: 'hash',
        icon: <Database size={14} />,
        run: () => onSwitchSpace('swarm'),
      },
      {
        id: 'action-new-tab',
        title: 'New Tab',
        subtitle: 'Open a fresh Kintsugi browser tab',
        category: 'Quick Spaces & Actions',
        keywords: 'new tab open window browser create',
        badge: '⌘T',
        badgeVariant: 'gold',
        icon: <Plus size={14} />,
        run: () => onNewTab(),
      },
      {
        id: 'action-theme',
        title: 'Toggle Dark/Light Theme',
        subtitle: theme === 'dark' ? 'Switch to Frosted Light mode' : 'Switch to Logic Noir Dark mode',
        category: 'Quick Spaces & Actions',
        keywords: 'toggle dark light theme appearance color mode noir frosted',
        badge: theme === 'dark' ? 'Light' : 'Dark',
        badgeVariant: 'gold',
        icon: theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />,
        run: () => onToggleTheme(),
      },
      {
        id: 'action-wire',
        title: 'Toggle Wire Inspector',
        subtitle: wireOpen ? 'Hide SXP9 binary frame inspector' : 'Open SXP9 binary frame inspector',
        category: 'Quick Spaces & Actions',
        keywords: 'toggle wire inspector sxp9 binary frames hex debug',
        badge: wireOpen ? 'Hide' : 'Show',
        badgeVariant: 'gold',
        icon: <Radio size={14} />,
        run: () => onToggleWire(),
      },
    );

    // 4. Pinned BLAKE3 Swarm Blobs
    for (const blob of blobs) {
      const uri = `hash://blake3:${blob.digestHex}`;
      const sizeLabel =
        blob.size >= 1024 ? `${(blob.size / 1024).toFixed(1)} KiB` : `${blob.size} B`;
      items.push({
        id: `blob-${blob.digestHex}`,
        title: blob.name,
        subtitle: `hash://blake3:${blob.digestHex.slice(0, 22)}… · ${sizeLabel}`,
        category: 'Swarm Blobs',
        keywords: `${blob.name} ${blob.mime} ${uri} blake3 hash blob swarm ${blob.peers.join(' ')}`,
        badge: 'hash://',
        badgeVariant: 'hash',
        icon: <Database size={14} />,
        run: () => onNavigate(uri),
      });
    }

    return items;
  }, [
    pinnedNodes,
    discoveredPeers,
    blobs,
    theme,
    wireOpen,
    onNavigate,
    onSwitchSpace,
    onToggleTheme,
    onToggleWire,
    onNewTab,
  ]);

  const filteredItems = useMemo<PaletteItem[]>(() => {
    const trimmed = query.trim();
    const scored: Array<{ item: PaletteItem; score: number }> = [];

    // Direct URI shortcut when user types a valid scheme
    if (trimmed && URI_SCHEMES.some((s) => trimmed.toLowerCase().startsWith(s))) {
      const lower = trimmed.toLowerCase();
      const variant = lower.startsWith('live://')
        ? 'live'
        : lower.startsWith('hash://')
          ? 'hash'
          : lower.startsWith('cap://')
            ? 'cap'
            : 'xp';
      scored.push({
        item: {
          id: 'direct-uri',
          title: `Navigate to ${trimmed}`,
          subtitle: 'Open directly in active tab',
          category: 'Direct URI',
          keywords: trimmed,
          badge: 'Open',
          badgeVariant: variant,
          icon: <Compass size={14} />,
          run: () => onNavigate(trimmed),
        },
        score: 2000,
      });
    }

    for (const item of allItems) {
      if (!trimmed) {
        scored.push({ item, score: 1 });
      } else {
        const titleScore = fuzzyScore(trimmed, item.title);
        const subScore = fuzzyScore(trimmed, item.subtitle);
        const kwScore = fuzzyScore(trimmed, item.keywords);
        const best = Math.max(titleScore * 1.35, subScore, kwScore * 0.85);
        if (best > 0) {
          scored.push({ item, score: best });
        }
      }
    }

    if (trimmed) {
      scored.sort((a, b) => b.score - a.score);
    }

    return scored.map((s) => s.item);
  }, [query, allItems, onNavigate]);

  // Clamp selection when results change
  useEffect(() => {
    setSelectedIndex(0);
  }, [query, open]);

  // Keep selected row visible in scroll container
  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-selected="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [selectedIndex, open]);

  const executeItem = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filteredItems.length > 0) {
        setSelectedIndex((idx) => (idx + 1) % filteredItems.length);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filteredItems.length > 0) {
        setSelectedIndex((idx) => (idx - 1 + filteredItems.length) % filteredItems.length);
      }
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      executeItem(filteredItems[selectedIndex]);
    }
  };

  if (!open) return null;

  // Group items by category while preserving flat index for keyboard nav
  const grouped: Array<{ category: ItemCategory; entries: Array<{ item: PaletteItem; flatIndex: number }> }> = [];
  const categoryMap = new Map<ItemCategory, Array<{ item: PaletteItem; flatIndex: number }>>();

  filteredItems.forEach((item, flatIndex) => {
    let bucket = categoryMap.get(item.category);
    if (!bucket) {
      bucket = [];
      categoryMap.set(item.category, bucket);
      grouped.push({ category: item.category, entries: bucket });
    }
    bucket.push({ item, flatIndex });
  });

  return (
    <div
      className="spotlight-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Kintsugi Command Palette"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="spotlight-modal" onKeyDown={handleKeyDown}>
        {/* Search Input Header */}
        <div className="spotlight-input-row">
          <Search size={17} className="spotlight-search-icon" />
          <input
            ref={inputRef}
            className="spotlight-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search mesh nodes, XP apps, spaces, or hash://blake3 blobs…"
            spellCheck={false}
            autoComplete="off"
          />
          <span className="kbd-hint">ESC</span>
        </div>

        {/* Fuzzy Results List */}
        <div className="spotlight-list" ref={listRef} role="listbox">
          {grouped.length === 0 ? (
            <div className="spotlight-empty">
              <Server size={20} style={{ opacity: 0.45, marginBottom: 6 }} />
              <div>No matching nodes, apps, or blobs for “{query}”</div>
            </div>
          ) : (
            grouped.map((group) => (
              <div key={group.category} className="spotlight-group">
                <div className="spotlight-group-label">{group.category}</div>
                {group.entries.map(({ item, flatIndex }) => {
                  const isSelected = flatIndex === selectedIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={isSelected}
                      data-selected={isSelected ? 'true' : 'false'}
                      className={`spotlight-row ${isSelected ? 'selected' : ''}`}
                      onMouseEnter={() => setSelectedIndex(flatIndex)}
                      onClick={() => executeItem(item)}
                    >
                      <span className="spotlight-row-icon">
                        {item.dotColor ? (
                          <span
                            className="node-dot"
                            style={{
                              background: item.dotColor,
                              boxShadow: `0 0 8px ${item.dotColor}`,
                            }}
                          />
                        ) : (
                          item.icon
                        )}
                      </span>
                      <span className="spotlight-row-text">
                        <span className="spotlight-row-title">{item.title}</span>
                        <span className="spotlight-row-sub">{item.subtitle}</span>
                      </span>
                      {item.badge && (
                        <span className={`spotlight-badge variant-${item.badgeVariant ?? 'xp'}`}>
                          {item.badge}
                        </span>
                      )}
                      {isSelected && (
                        <span className="spotlight-enter-hint" aria-hidden="true">
                          <CornerDownLeft size={12} />
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        {/* Quiet Footer Hints */}
        <div className="spotlight-footer">
          <span className="spotlight-footer-left">
            <span className="kintsugi-dot" />
            <span>Kintsugi Spotlight</span>
          </span>
          <span className="spotlight-footer-keys">
            <span>↑↓ Navigate</span>
            <span>↵ Open</span>
            <span>⌘T New Tab</span>
          </span>
        </div>
      </div>
    </div>
  );
};
