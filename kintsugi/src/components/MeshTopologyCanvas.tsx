import React, { useEffect, useRef } from 'react';

interface MeshNode {
  id: string;
  label: string;
  role: string;
  uri: string;
  colorDark: string;
  colorLight: string;
  orbitRadius: number;
  angleOffset: number;
  zOffset: number;
}

const MESH_NODES: MeshNode[] = [
  {
    id: 'local',
    label: 'local',
    role: 'Kintsugi Control',
    uri: 'xp://local',
    colorDark: '#2d7aff',
    colorLight: '#2d7aff',
    orbitRadius: 0,
    angleOffset: 0,
    zOffset: 0,
  },
  {
    id: 'beau-5090',
    label: 'beau-5090',
    role: 'RTX 5090 · 32GB',
    uri: 'xp://beau-5090',
    colorDark: '#00c2a8',
    colorLight: '#009985',
    orbitRadius: 116,
    angleOffset: 0.42,
    zOffset: 16,
  },
  {
    id: 'zimacube',
    label: 'zimacube',
    role: 'BLAKE3 Vault',
    uri: 'xp://zimacube',
    colorDark: '#f59e0b',
    colorLight: '#d97706',
    orbitRadius: 132,
    angleOffset: 2.52,
    zOffset: -18,
  },
  {
    id: 'macbook-m5',
    label: 'macbook-m5',
    role: 'Apple Silicon Edge',
    uri: 'xp://macbook-m5',
    colorDark: '#9b5de5',
    colorLight: '#7f41cc',
    orbitRadius: 122,
    angleOffset: 4.55,
    zOffset: 10,
  },
];

interface Props {
  title: string;
  onNavigateNode: (uri: string) => void;
}

export const MeshTopologyCanvas: React.FC<Props> = ({ title, onNavigateNode }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const projectedRef = useRef<Array<{ node: MeshNode; x: number; y: number; r: number }>>([]);
  const hoverIdRef = useRef<string | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let t = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      canvas.width = Math.max(1, Math.floor(rect.width * dpr));
      canvas.height = Math.max(1, Math.floor(rect.height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener('resize', resize);

    const draw = () => {
      t += 0.0055;
      const isLight = document.documentElement.dataset.theme === 'light';
      const rect = canvas.getBoundingClientRect();
      const w = rect.width;
      const h = rect.height;
      const cx = w / 2;
      const cy = h / 2 - 4;

      ctx.clearRect(0, 0, w, h);

      // Soft ambient spatial radial glow behind constellation center
      const bgGlow = ctx.createRadialGradient(cx, cy, 8, cx, cy, Math.max(w, h) * 0.48);
      if (isLight) {
        bgGlow.addColorStop(0, 'rgba(45, 122, 255, 0.08)');
        bgGlow.addColorStop(0.5, 'rgba(155, 93, 229, 0.04)');
        bgGlow.addColorStop(1, 'rgba(255, 255, 255, 0)');
      } else {
        bgGlow.addColorStop(0, 'rgba(45, 122, 255, 0.12)');
        bgGlow.addColorStop(0.5, 'rgba(155, 93, 229, 0.05)');
        bgGlow.addColorStop(1, 'rgba(19, 19, 22, 0)');
      }
      ctx.fillStyle = bgGlow;
      ctx.fillRect(0, 0, w, h);

      // Whisper-faint orbital ellipses
      for (const radius of [78, 128]) {
        ctx.beginPath();
        ctx.ellipse(cx, cy, radius * 1.48, radius * 0.54, 0, 0, Math.PI * 2);
        ctx.strokeStyle = isLight ? 'rgba(29, 29, 31, 0.06)' : 'rgba(230, 230, 235, 0.06)';
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // 3D projected positions
      const projected = MESH_NODES.map((node) => {
        if (node.orbitRadius === 0) {
          return { node, x: cx, y: cy, z: 0, r: 17 };
        }
        const a = node.angleOffset + t * 0.55;
        const x3 = Math.cos(a) * node.orbitRadius * 1.48;
        const z3 = Math.sin(a) * node.orbitRadius;
        const y3 = Math.sin(a) * node.orbitRadius * 0.5 + node.zOffset * Math.cos(t * 0.8);
        const scale = 1 + z3 / 680;
        return {
          node,
          x: cx + x3 * scale,
          y: cy + y3 * scale,
          z: z3,
          r: 13 * scale,
        };
      });

      projectedRef.current = projected.map((p) => ({
        node: p.node,
        x: p.x,
        y: p.y,
        r: p.r + 10,
      }));

      // Delicate gossamer Bezier curves + luminous drifting pulse
      const center = projected[0];
      for (let i = 1; i < projected.length; i++) {
        const peer = projected[i];
        const color = isLight ? peer.node.colorLight : peer.node.colorDark;

        // Slight organic curve control point
        const mx = (center.x + peer.x) / 2;
        const my = (center.y + peer.y) / 2 - 14;

        const grad = ctx.createLinearGradient(center.x, center.y, peer.x, peer.y);
        grad.addColorStop(0, isLight ? 'rgba(45, 122, 255, 0.34)' : 'rgba(45, 122, 255, 0.42)');
        grad.addColorStop(1, `${color}66`);

        ctx.beginPath();
        ctx.moveTo(center.x, center.y);
        ctx.quadraticCurveTo(mx, my, peer.x, peer.y);
        ctx.strokeStyle = grad;
        ctx.lineWidth = 1.35;
        ctx.stroke();

        // Subtle outer peer-to-peer gossamer chord
        const nextPeer = projected[i === projected.length - 1 ? 1 : i + 1];
        ctx.beginPath();
        ctx.moveTo(peer.x, peer.y);
        ctx.lineTo(nextPeer.x, nextPeer.y);
        ctx.strokeStyle = isLight ? 'rgba(29, 29, 31, 0.06)' : 'rgba(230, 230, 235, 0.07)';
        ctx.lineWidth = 0.9;
        ctx.stroke();

        // Smooth light pulse gliding along the quadratic curve
        const u = (t * 0.9 + i * 0.33) % 1;
        const inv = 1 - u;
        const px = inv * inv * center.x + 2 * inv * u * mx + u * u * peer.x;
        const py = inv * inv * center.y + 2 * inv * u * my + u * u * peer.y;

        const pulseGrad = ctx.createRadialGradient(px, py, 0.5, px, py, 8);
        pulseGrad.addColorStop(0, isLight ? color : '#ffffff');
        pulseGrad.addColorStop(0.4, `${color}aa`);
        pulseGrad.addColorStop(1, `${color}00`);
        ctx.beginPath();
        ctx.arc(px, py, 8, 0, Math.PI * 2);
        ctx.fillStyle = pulseGrad;
        ctx.fill();
      }

      // Draw luminous glass orbs back-to-front
      const sorted = [...projected].sort((a, b) => a.z - b.z);
      for (const p of sorted) {
        const hovered = hoverIdRef.current === p.node.id;
        const color = isLight ? p.node.colorLight : p.node.colorDark;
        const radius = p.r + (hovered ? 2.5 : 0);

        // Soft outer luminous halo
        const halo = ctx.createRadialGradient(p.x, p.y, radius * 0.5, p.x, p.y, radius * 2.2);
        halo.addColorStop(0, `${color}${hovered ? '38' : '22'}`);
        halo.addColorStop(1, `${color}00`);
        ctx.beginPath();
        ctx.arc(p.x, p.y, radius * 2.2, 0, Math.PI * 2);
        ctx.fillStyle = halo;
        ctx.fill();

        // Frosted glass orb body
        const orbGrad = ctx.createRadialGradient(
          p.x - radius * 0.32,
          p.y - radius * 0.32,
          radius * 0.15,
          p.x,
          p.y,
          radius,
        );
        if (isLight) {
          orbGrad.addColorStop(0, '#ffffff');
          orbGrad.addColorStop(0.65, '#f2f3f7');
          orbGrad.addColorStop(1, `${color}30`);
        } else {
          orbGrad.addColorStop(0, 'rgba(255, 255, 255, 0.28)');
          orbGrad.addColorStop(0.45, 'rgba(46, 46, 51, 0.92)');
          orbGrad.addColorStop(1, `${color}44`);
        }

        ctx.beginPath();
        ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = orbGrad;
        ctx.fill();

        // Specular rim
        ctx.lineWidth = hovered ? 2 : 1.3;
        ctx.strokeStyle = hovered ? color : `${color}b0`;
        ctx.stroke();

        // Inner pearl core
        ctx.beginPath();
        ctx.arc(p.x, p.y, 3.6, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();

        // Crisp SF Pro typography
        ctx.font = '600 12px -apple-system, BlinkMacSystemFont, "SF Pro Text", "Geist", sans-serif';
        ctx.fillStyle = isLight ? '#1d1d1f' : '#e6e6eb';
        ctx.textAlign = 'center';
        ctx.fillText(p.node.label, p.x, p.y + radius + 16);

        ctx.font = '400 10.5px -apple-system, BlinkMacSystemFont, "SF Pro Text", "Geist", sans-serif';
        ctx.fillStyle = isLight ? '#6e6e77' : '#94949e';
        ctx.fillText(p.node.role, p.x, p.y + radius + 30);
      }

      animId = requestAnimationFrame(draw);
    };

    animId = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
    };
  }, []);

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hit = projectedRef.current.find((p) => Math.hypot(p.x - mx, p.y - my) <= p.r + 6);
    hoverIdRef.current = hit ? hit.node.id : null;
    e.currentTarget.style.cursor = hit ? 'pointer' : 'default';
  };

  const handleClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hit = projectedRef.current.find((p) => Math.hypot(p.x - mx, p.y - my) <= p.r + 6);
    if (hit) {
      onNavigateNode(hit.node.uri);
    }
  };

  return (
    <div className="sxui-box" style={{ padding: 0, overflow: 'hidden' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '14px 18px',
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        <span style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--text-primary)' }}>
          {title || 'Mesh Constellation'}
        </span>
        <span className="badge badge-blue">Click any node to navigate</span>
      </div>
      <canvas
        ref={canvasRef}
        onMouseMove={handleMouseMove}
        onClick={handleClick}
        style={{
          width: '100%',
          height: 270,
          display: 'block',
          background: 'transparent',
        }}
      />
    </div>
  );
};
