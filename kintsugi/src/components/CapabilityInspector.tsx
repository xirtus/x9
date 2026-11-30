import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Binary,
  CheckCircle2,
  Copy,
  KeyRound,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { bytesToHex } from '../sxp/blake3';
import {
  attenuateCapToken,
  authorizeCapToken,
  CapError,
  CapToken,
  capTokenToUri,
  encodeCapToken,
  formatRights,
  mintCapToken,
  Rights,
  RIGHTS_LIST,
} from '../sxp/cap';
import { SxpClient } from '../sxp/client';
import { formatHexDump, Status, statusName } from '../sxp/wire';

interface Props {
  client: SxpClient;
  inspectedCap?: CapToken | null;
  onNotify: (msg: string) => void;
}

const RIGHT_DESCRIPTIONS: Record<string, string> = {
  READ: 'Read files & UI trees',
  WRITE: 'Mutate state & actions',
  STREAM: 'Subscribe to live feeds',
  EXEC: 'Run sandboxed actions',
  DELEGATE: 'Mint child tokens',
};

const TTL_PRESETS = [
  { label: '5 min', secs: '300' },
  { label: '1 hour', secs: '3600' },
  { label: '24 hours', secs: '86400' },
  { label: 'Session', secs: '0' },
];

export const CapabilityInspector: React.FC<Props> = ({
  client,
  inspectedCap,
  onNotify,
}) => {
  const activeCap = client.getActiveCap();
  const displayCap = inspectedCap ?? activeCap;

  const [childPrefix, setChildPrefix] = useState('/telemetry');
  const [childRights, setChildRights] = useState<number>(Rights.READ | Rights.STREAM);
  const [childTtlSecs, setChildTtlSecs] = useState<string>('3600');
  const [mintedCap, setMintedCap] = useState<CapToken | null>(null);
  const [attenuateError, setAttenuateError] = useState<string | null>(null);

  const [probePath, setProbePath] = useState('/telemetry/temp');
  const [probeRight, setProbeRight] = useState<number>(Rights.READ);
  const [probePku, setProbePku] = useState<number>(activeCap.pkuDomain);
  const [showRawBytes, setShowRawBytes] = useState(false);

  const activeUri = useMemo(() => capTokenToUri(displayCap), [displayCap]);
  const mintedUri = useMemo(() => (mintedCap ? capTokenToUri(mintedCap) : ''), [mintedCap]);

  const probeResult = useMemo(() => {
    try {
      authorizeCapToken(displayCap, probePath, probeRight, probePku);
      return { ok: true as const, message: 'Allowed — Capability scope and PKU domain verified.' };
    } catch (e) {
      const code = e instanceof CapError ? e.code : 'PermissionDenied';
      const msg = e instanceof Error ? e.message : String(e);
      return { ok: false as const, code, message: msg };
    }
  }, [displayCap, probePath, probeRight, probePku]);

  const toggleRight = (bit: number) => {
    setChildRights((prev) => (prev & bit ? prev & ~bit : prev | bit));
  };

  const handleMintAttenuated = async () => {
    setAttenuateError(null);
    const ttl = Number(childTtlSecs);
    const newExpiresAt =
      Number.isFinite(ttl) && ttl > 0
        ? BigInt(Math.floor(Date.now() / 1000) + Math.floor(ttl))
        : 0n;

    try {
      if (inspectedCap) {
        const derived = attenuateCapToken(displayCap, {
          newRights: childRights,
          newExpiresAt,
          newPrefix: childPrefix.trim(),
        });
        setMintedCap(derived);
        onNotify(`Minted restricted token for ${derived.pathPrefix}`);
        return;
      }

      const res = await client.requestCapGrant(
        displayCap.subject,
        childRights,
        newExpiresAt,
        childPrefix.trim(),
      );
      if (res.status === Status.Ok && res.token) {
        setMintedCap(res.token);
        onNotify(`Minted signed token for ${res.token.pathPrefix}`);
      } else {
        setMintedCap(null);
        setAttenuateError(`CapGrant rejected: ${statusName(res.status)}`);
      }
    } catch (e) {
      setMintedCap(null);
      setAttenuateError(e instanceof CapError ? `${e.code}: ${e.message}` : String(e));
    }
  };

  const handleResetRootCap = () => {
    const root = mintCapToken({
      issuer: activeCap.issuer,
      subject: activeCap.subject,
      rights: Rights.ALL,
      pkuDomain: 7,
      expiresAt: BigInt(Math.floor(Date.now() / 1000) + 86400),
      pathPrefix: '/',
    });
    client.setActiveCap(root);
    setMintedCap(null);
    setAttenuateError(null);
    onNotify('Restored full root capability (PKU Domain D7)');
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text);
    onNotify(`Copied ${label}`);
  };

  return (
    <div className="stage-scroll">
      <div className="stage-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Trust & Capabilities</h1>
            <div className="page-subtitle">
              <span>Hardware-enforced PKU isolation & monotonic delegation</span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className={`pill-btn pill-btn-sm ${showRawBytes ? 'pill-btn-primary' : ''}`}
              onClick={() => setShowRawBytes((v) => !v)}
            >
              <Binary size={13} />
              <span>{showRawBytes ? 'Hide Binary' : '208B Token'}</span>
            </button>
            <button type="button" className="pill-btn pill-btn-sm" onClick={handleResetRootCap}>
              <RotateCcw size={12} />
              <span>Reset Root</span>
            </button>
          </div>
        </div>

        <div className="two-col-grid" style={{ alignItems: 'start' }}>
          {/* Active Session Capability Card */}
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <span className="card-title">
                <Shield size={16} style={{ color: 'var(--accent-violet)' }} />
                Active Session Token
              </span>
              <span className="badge badge-violet">PKU Domain D{displayCap.pkuDomain}</span>
            </div>

            {/* Human-readable summary tiles */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div
                style={{
                  padding: '12px 14px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--glass-well)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ fontSize: 11, color: 'var(--text-tertiary)', marginBottom: 4 }}>
                  Authorized Scope
                </div>
                <div className="mono" style={{ fontSize: 14, fontWeight: 600, color: 'var(--accent-green)' }}>
                  {displayCap.pathPrefix}
                </div>
              </div>

              <div
                style={{
                  padding: '12px 14px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--glass-well)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ fontSize: 11, color: 'var(--text-tertiary)', marginBottom: 4 }}>
                  Expiration
                </div>
                <div style={{ fontSize: 13, fontWeight: 500, color: 'var(--text-primary)' }}>
                  {displayCap.expiresAt === 0n
                    ? 'Session-scoped'
                    : new Date(Number(displayCap.expiresAt) * 1000).toLocaleString()}
                </div>
              </div>
            </div>

            {/* Granted Permissions */}
            <div>
              <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Granted Permissions
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                {RIGHTS_LIST.map((r) => {
                  const held = (displayCap.rights & r.bit) !== 0;
                  return (
                    <span
                      key={r.label}
                      className={`badge ${held ? 'badge-violet' : ''}`}
                      style={{ opacity: held ? 1 : 0.35, padding: '5px 11px' }}
                    >
                      {r.label.charAt(0) + r.label.slice(1).toLowerCase()}
                    </span>
                  );
                })}
              </div>
            </div>

            {/* Cryptographic Identities */}
            <div
              style={{
                padding: '12px 14px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--glass-well)',
                border: '1px solid var(--border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: 7,
                fontSize: 12,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                <span style={{ color: 'var(--text-tertiary)' }}>Issuer (Ed25519)</span>
                <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                  {bytesToHex(displayCap.issuer).slice(0, 20)}…
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                <span style={{ color: 'var(--text-tertiary)' }}>Subject Node</span>
                <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                  {bytesToHex(displayCap.subject).slice(0, 20)}…
                </span>
              </div>
            </div>

            {/* Copyable cap:// URI */}
            <div style={{ display: 'flex', gap: 8 }}>
              <input className="glass-input mono" style={{ fontSize: 11.5 }} readOnly value={activeUri} />
              <button
                type="button"
                className="pill-btn pill-btn-sm"
                style={{ height: 38, padding: '0 14px' }}
                onClick={() => copyText(activeUri, 'cap:// URI')}
              >
                <Copy size={13} />
                <span>Copy</span>
              </button>
            </div>

            {showRawBytes && (
              <div className="code-well" style={{ maxHeight: 190, whiteSpace: 'pre' }}>
                {formatHexDump(encodeCapToken(displayCap))}
              </div>
            )}
          </div>

          {/* Monotonic Attenuation (Delegate Narrower Token) */}
          <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <span className="card-title">
                <KeyRound size={16} style={{ color: 'var(--accent-blue)' }} />
                Delegate Restricted Access
              </span>
              <span className="badge badge-blue">Zero Escalation</span>
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)', marginBottom: 6 }}>
                Narrower Path Prefix
              </div>
              <input
                className="glass-input mono"
                value={childPrefix}
                onChange={(e) => setChildPrefix(e.target.value)}
                placeholder="/telemetry"
              />
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Permissions
              </div>
              <div className="perm-grid">
                {RIGHTS_LIST.map((r) => {
                  const selected = (childRights & r.bit) !== 0;
                  return (
                    <button
                      key={r.label}
                      type="button"
                      className={`perm-toggle ${selected ? 'on' : ''}`}
                      onClick={() => toggleRight(r.bit)}
                      title={RIGHT_DESCRIPTIONS[r.label]}
                    >
                      <span style={{ fontSize: 12.5, fontWeight: 500 }}>
                        {r.label.charAt(0) + r.label.slice(1).toLowerCase()}
                      </span>
                      <span className="switch-track">
                        <span className="switch-thumb" />
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Lifetime
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <div className="segmented">
                  {TTL_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      className={`segmented-btn ${childTtlSecs === p.secs ? 'active' : ''}`}
                      onClick={() => setChildTtlSecs(p.secs)}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <input
                  className="glass-input mono"
                  style={{ width: 96, height: 32, fontSize: 12 }}
                  value={childTtlSecs}
                  onChange={(e) => setChildTtlSecs(e.target.value)}
                  placeholder="sec"
                  title="Custom TTL in seconds"
                />
              </div>
            </div>

            <button type="button" className="pill-btn pill-btn-primary" onClick={handleMintAttenuated}>
              <KeyRound size={14} />
              <span>Mint Attenuated Token</span>
            </button>

            {attenuateError && (
              <div
                style={{
                  padding: '11px 14px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--accent-rose-soft)',
                  border: '1px solid var(--accent-rose-border)',
                  color: 'var(--accent-rose)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 9,
                  fontSize: 12.5,
                }}
              >
                <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                <span>{attenuateError}</span>
              </div>
            )}

            {mintedCap && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 'var(--radius-md)',
                  background: 'var(--accent-green-soft)',
                  border: '1px solid var(--accent-green-border)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span
                    style={{
                      color: 'var(--accent-green)',
                      fontSize: 13,
                      fontWeight: 600,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                    }}
                  >
                    <CheckCircle2 size={15} />
                    Token Verified
                  </span>
                  <span className="badge badge-green mono">
                    {mintedCap.pathPrefix} · {formatRights(mintedCap.rights).join(' | ') || 'NONE'}
                  </span>
                </div>

                <div style={{ display: 'flex', gap: 8 }}>
                  <input className="glass-input mono" style={{ fontSize: 11.5 }} readOnly value={mintedUri} />
                  <button
                    type="button"
                    className="pill-btn pill-btn-sm"
                    style={{ height: 38 }}
                    onClick={() => copyText(mintedUri, 'derived cap:// URI')}
                  >
                    <Copy size={12} />
                  </button>
                </div>

                <button
                  type="button"
                  className="pill-btn pill-btn-green pill-btn-sm"
                  onClick={async () => {
                    const res = await client.attachCap(mintedCap);
                    if (res.status === Status.Ok) {
                      onNotify(`Attached restricted token (${mintedCap.pathPrefix}) · PKU D${res.pkuDomain ?? mintedCap.pkuDomain}`);
                    } else {
                      onNotify(`Attach rejected: ${statusName(res.status)}`);
                    }
                  }}
                >
                  Apply to Active Session
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Live Policy Simulator */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card-header" style={{ marginBottom: 0 }}>
            <span className="card-title">
              {probeResult.ok ? (
                <ShieldCheck size={16} style={{ color: 'var(--accent-green)' }} />
              ) : (
                <ShieldAlert size={16} style={{ color: 'var(--accent-rose)' }} />
              )}
              Authorization Policy Simulator
            </span>
            <span className={`badge ${probeResult.ok ? 'badge-green' : 'badge-rose'}`}>
              {probeResult.ok ? 'Allowed' : `Denied · ${probeResult.code}`}
            </span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr', gap: 12 }}>
            <div>
              <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)', marginBottom: 5 }}>Target Path</div>
              <input
                className="glass-input mono"
                value={probePath}
                onChange={(e) => setProbePath(e.target.value)}
              />
            </div>
            <div>
              <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)', marginBottom: 5 }}>Required Right</div>
              <select
                className="glass-select"
                value={probeRight}
                onChange={(e) => setProbeRight(Number(e.target.value))}
              >
                {RIGHTS_LIST.map((r) => (
                  <option key={r.label} value={r.bit}>
                    {r.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)', marginBottom: 5 }}>Caller PKU Domain</div>
              <input
                className="glass-input tabular"
                type="number"
                min={0}
                max={15}
                value={probePku}
                onChange={(e) => setProbePku(Number(e.target.value))}
              />
            </div>
          </div>

          <div
            style={{
              fontSize: 13,
              fontWeight: 500,
              color: probeResult.ok ? 'var(--accent-green)' : 'var(--accent-rose)',
            }}
          >
            {probeResult.message}
          </div>
        </div>
      </div>
    </div>
  );
};
