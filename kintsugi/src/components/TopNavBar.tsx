import React, { useEffect, useRef, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Moon,
  PanelLeft,
  Plus,
  Radio,
  RotateCw,
  Sun,
  X,
} from 'lucide-react';
import { ClientMetrics } from '../sxp/client';

export interface BrowserTabSummary {
  id: string;
  title: string;
  uri: string;
  space: 'ui' | 'namespace' | 'cap' | 'swarm';
}

interface QuickDestination {
  title: string;
  uri: string;
  scheme: 'xp' | 'live' | 'hash' | 'cap';
}

interface Props {
  currentUri: string;
  metrics: ClientMetrics;
  sampleHashUri: string;
  sampleCapUri: string;
  theme: 'dark' | 'light';
  sidebarOpen: boolean;
  wireOpen: boolean;
  wireCount: number;
  canGoBack: boolean;
  canGoForward: boolean;
  tabs: BrowserTabSummary[];
  activeTabId: string;
  discoveredPeers?: string[];
  onSelectTab: (tabId: string) => void;
  onNewTab: () => void;
  onCloseTab: (tabId: string) => void;
  onOpenCommandPalette: () => void;
  onToggleSidebar: () => void;
  onToggleTheme: () => void;
  onToggleWire: () => void;
  onBack: () => void;
  onForward: () => void;
  onReload: () => void;
  onNavigate: (uri: string) => void;
  onReconnect: () => void;
}

function detectScheme(uri: string): 'xp' | 'live' | 'hash' | 'cap' {
  if (uri.startsWith('live://')) return 'live';
  if (uri.startsWith('hash://')) return 'hash';
  if (uri.startsWith('cap://')) return 'cap';
  return 'xp';
}

function tabSchemeDotColor(space: BrowserTabSummary['space']): string {
  switch (space) {
    case 'namespace':
      return 'var(--accent-green)';
    case 'cap':
      return 'var(--accent-violet)';
    case 'swarm':
      return 'var(--accent-amber)';
    default:
      return 'var(--accent-blue)';
  }
}

export const TopNavBar: React.FC<Props> = ({
  currentUri,
  metrics,
  sampleHashUri,
  sampleCapUri,
  theme,
  sidebarOpen,
  wireOpen,
  wireCount,
  canGoBack,
  canGoForward,
  tabs,
  activeTabId,
  discoveredPeers = [],
  onSelectTab,
  onNewTab,
  onCloseTab,
  onOpenCommandPalette,
  onToggleSidebar,
  onToggleTheme,
  onToggleWire,
  onBack,
  onForward,
  onReload,
  onNavigate,
  onReconnect,
}) => {
  const [inputValue, setInputValue] = useState(currentUri);
  const [focused, setFocused] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setInputValue(currentUri);
  }, [currentUri]);

  // Global ⌘L / Ctrl+L shortcut to focus Omni-Address Pill (⌘K opens Spotlight Palette)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close suggestions when clicking outside
  useEffect(() => {
    if (!focused) return;
    const onClickOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setFocused(false);
      }
    };
    window.addEventListener('mousedown', onClickOutside);
    return () => window.removeEventListener('mousedown', onClickOutside);
  }, [focused]);

  const scheme = detectScheme(inputValue);

  const extraPeerDests: QuickDestination[] = discoveredPeers
    .filter((p) => !['local', 'beau-5090', 'zimacube'].includes(p.toLowerCase()))
    .map((p) => ({
      title: `${p} (Live Peer)`,
      uri: `xp://${p}`,
      scheme: 'xp' as const,
    }));

  const destinations: QuickDestination[] = [
    { title: 'Local Control Plane', uri: 'xp://local', scheme: 'xp' },
    { title: 'Beau-5090 Compute', uri: 'xp://beau-5090', scheme: 'xp' },
    { title: 'ZimaCube Vault', uri: 'xp://zimacube', scheme: 'xp' },
    ...extraPeerDests,
    { title: 'Xirtus Metaspace', uri: 'xp://local/metaspace/xirtus', scheme: 'xp' },
    { title: 'P2P Drive', uri: 'xp://local/drive', scheme: 'xp' },
    { title: 'Collaborative Manifesto', uri: 'xp://local/docs/manifesto', scheme: 'xp' },
    { title: 'Spread Eagle Sheet', uri: 'xp://local/sheets/nicholas-estate-strategies', scheme: 'xp' },
    { title: 'Assuit Local-HTML Doc', uri: 'xp://local/docs/assuit', scheme: 'xp' },
    { title: 'Live Telemetry Stream', uri: 'live://local/telemetry/summary', scheme: 'live' },
    { title: 'Pinned BLAKE3 Blob', uri: sampleHashUri, scheme: 'hash' },
    { title: 'Active Capability Token', uri: sampleCapUri, scheme: 'cap' },
  ];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const next = inputValue.trim();
    if (next) {
      onNavigate(next);
      setFocused(false);
      inputRef.current?.blur();
    }
  };

  const modeLabel =
    metrics.mode === 'gateway'
      ? 'Live'
      : metrics.mode === 'connecting'
        ? 'Connecting'
        : 'Loopback';

  const canCloseTabs = tabs.length > 1;

  return (
    <div className="top-chrome-stack">
      <header className="top-chrome">
        {/* Left: Traffic-light-inspired spacing + Sidebar & History controls */}
        <div className="chrome-left">
          <div className="traffic-spacer" aria-hidden="true">
            <span className="traffic-dot close" />
            <span className="traffic-dot min" />
            <span className="traffic-dot max" />
          </div>

          <div className="kintsugi-brand" title="Kintsugi — XP Mesh Browser">
            <span className="kintsugi-dot" />
            <span className="kintsugi-wordmark">Kintsugi</span>
          </div>

          <span className="chrome-divider" />

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleSidebar}
            title={sidebarOpen ? 'Hide Sidebar (⌘\\)' : 'Show Sidebar (⌘\\)'}
            style={{
              color: sidebarOpen ? 'var(--text-primary)' : 'var(--text-secondary)',
            }}
          >
            <PanelLeft size={16} />
          </button>

          <span className="chrome-divider" />

          <button
            type="button"
            className="icon-btn"
            onClick={onBack}
            disabled={!canGoBack}
            title="Back"
          >
            <ChevronLeft size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={onForward}
            disabled={!canGoForward}
            title="Forward"
          >
            <ChevronRight size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={onReload}
            title="Reload current view"
          >
            <RotateCw size={14} />
          </button>
        </div>

        {/* Center: Liquid Glass Omni-Address Pill */}
        <div className="omni-wrap" ref={wrapRef}>
          <form className="omni-pill" onSubmit={handleSubmit}>
            <span className={`scheme-capsule scheme-${scheme}`}>{scheme}://</span>
            <input
              ref={inputRef}
              className="omni-input"
              value={inputValue}
              onFocus={() => setFocused(true)}
              onChange={(e) => setInputValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setInputValue(currentUri);
                  setFocused(false);
                  inputRef.current?.blur();
                }
              }}
              placeholder="xp://local, live://, hash://blake3:, cap://"
              spellCheck={false}
              aria-label="Kintsugi Address Bar"
            />
            {!focused && (
              <button
                type="button"
                className="kbd-hint kbd-hint-btn"
                onClick={onOpenCommandPalette}
                title="Open Spotlight Command Palette (⌘K)"
              >
                ⌘K
              </button>
            )}
          </form>

          {focused && (
            <div className="omni-popover" role="listbox">
              <div className="omni-popover-label">Quick Destinations</div>
              {destinations.map((dest) => (
                <button
                  key={`${dest.title}-${dest.uri}`}
                  type="button"
                  className="omni-suggestion"
                  onMouseDown={(e) => {
                    e.preventDefault();
                    onNavigate(dest.uri);
                    setFocused(false);
                    inputRef.current?.blur();
                  }}
                >
                  <div className="omni-suggestion-left">
                    <span className={`scheme-capsule scheme-${dest.scheme}`} style={{ height: 22, fontSize: 10.5 }}>
                      {dest.scheme}://
                    </span>
                    <span className="omni-suggestion-title">{dest.title}</span>
                  </div>
                  <span className="omni-suggestion-uri">
                    {dest.uri.length > 42 ? `${dest.uri.slice(0, 40)}…` : dest.uri}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Right: Connection Status, Theme Toggle, Wire Inspector Sheet */}
        <div className="chrome-right">
          <button
            type="button"
            className="status-pill"
            onClick={onReconnect}
            title={`Gateway: ${metrics.gatewayUrl} · Click to probe live lugosid`}
          >
            <span className={`live-dot ${metrics.mode}`} />
            <span>{modeLabel}</span>
          </button>

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            title={theme === 'dark' ? 'Switch to Frosted Light' : 'Switch to Logic Noir Dark'}
          >
            {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
          </button>

          <button
            type="button"
            className={`status-pill ${wireOpen ? 'active' : ''}`}
            onClick={onToggleWire}
            title="Toggle SXP9 Binary Wire Inspector"
          >
            <Radio size={13} />
            <span>Inspector</span>
            {wireCount > 0 && (
              <span className="tabular" style={{ opacity: 0.65, fontSize: 11 }}>
                {wireCount}
              </span>
            )}
          </button>
        </div>
      </header>

      {/* Serene Liquid Glass Tab Strip (Safari / Arc-inspired) */}
      <div className="tab-strip" role="tablist" aria-label="Browser Tabs">
        <div className="tab-strip-scroll">
          {tabs.map((tab) => {
            const isActive = tab.id === activeTabId;
            return (
              <div
                key={tab.id}
                role="tab"
                aria-selected={isActive}
                tabIndex={0}
                className={`tab-pill ${isActive ? 'active' : ''}`}
                title={`${tab.title} — ${tab.uri}`}
                onClick={() => onSelectTab(tab.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectTab(tab.id);
                  }
                }}
              >
                <span
                  className="tab-pill-dot"
                  style={{
                    background: isActive ? 'var(--accent-gold)' : tabSchemeDotColor(tab.space),
                    boxShadow: isActive ? '0 0 7px var(--accent-gold-glow)' : 'none',
                  }}
                />
                <span className="tab-pill-title">{tab.title}</span>
                {canCloseTabs && (
                  <button
                    type="button"
                    className="tab-pill-close"
                    aria-label={`Close ${tab.title}`}
                    title="Close Tab (⌘W)"
                    onClick={(e) => {
                      e.stopPropagation();
                      onCloseTab(tab.id);
                    }}
                  >
                    <X size={11} />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        <button
          type="button"
          className="tab-new-btn"
          onClick={onNewTab}
          title="New Tab (⌘T)"
          aria-label="New Tab"
        >
          <Plus size={14} />
        </button>
      </div>
    </div>
  );
};
