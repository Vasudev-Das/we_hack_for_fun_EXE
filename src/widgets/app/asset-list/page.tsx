'use client';

import { useTheme, useWidgetSDK } from '@nitrostack/widgets';

export const dynamic = 'force-dynamic';

interface AdAsset {
  id: string;
  hostname: string;
  domain: string;
  assessmentId: string;
  type: string;
  os: string;
  ip: string;
  roles: string[];
  riskLevel: string;
  riskScore: number;
  findingCount: number;
  imageUrl: string;
}

interface DiscoverData {
  scope: string;
  type: string;
  assessmentId: string | null;
  count: number;
  assets: AdAsset[];
}

const RISK_COLORS: Record<string, { bg: string; fg: string; label: string }> = {
  critical: { bg: '#F43F5E', fg: '#ffffff', label: 'CRITICAL' },
  high: { bg: '#FB7185', fg: '#ffffff', label: 'HIGH' },
  medium: { bg: '#F59E0B', fg: '#1a1a1a', label: 'MEDIUM' },
  low: { bg: '#10B981', fg: '#ffffff', label: 'LOW' }
};

const TYPE_LABEL: Record<string, string> = {
  'domain-controller': 'Domain Controller',
  'certificate-authority': 'Certificate Authority',
  'member-server': 'Member Server',
  workstation: 'Workstation'
};

export default function AssetList() {
  const theme = useTheme();
  const { isReady, getToolOutput } = useWidgetSDK();

  const isDark = theme === 'dark';
  const bg = isDark ? '#0f0f12' : '#f8fafc';
  const cardBg = isDark ? '#1a1a1f' : '#ffffff';
  const text = isDark ? '#f5f5f7' : '#0f172a';
  const muted = isDark ? 'rgba(245,245,247,0.6)' : 'rgba(15,23,42,0.55)';
  const border = isDark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)';

  if (!isReady) {
    return <div style={{ padding: 24, color: muted }}>Initializing ADStrike…</div>;
  }

  const data = getToolOutput<DiscoverData>();
  if (!data) {
    return <div style={{ padding: 24, color: muted }}>Loading assets…</div>;
  }

  const assets = data.assets ?? [];

  return (
    <div
      style={{
        padding: 20,
        background: bg,
        borderRadius: 16,
        color: text,
        fontFamily: 'ui-sans-serif, system-ui, -apple-system, sans-serif'
      }}
    >
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', marginBottom: 16, gap: 8, flexWrap: 'wrap' }}>
        <div>
          <div style={{ fontSize: 18, fontWeight: 700, letterSpacing: -0.3 }}>Discovered AD Assets</div>
          <div style={{ fontSize: 13, color: muted, marginTop: 2 }}>
            Scope: <strong style={{ color: text }}>{data.scope}</strong>
            {data.assessmentId ? ` · ${data.assessmentId}` : ''}
          </div>
        </div>
        <span
          style={{
            fontSize: 12,
            fontWeight: 600,
            padding: '4px 10px',
            borderRadius: 999,
            background: '#F43F5E',
            color: '#fff'
          }}
        >
          {assets.length} asset{assets.length === 1 ? '' : 's'}
        </span>
      </div>

      {assets.length === 0 ? (
        <div style={{ padding: 32, textAlign: 'center', color: muted, border: `1px dashed ${border}`, borderRadius: 12 }}>
          No assets matched this scope.
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(240px, 1fr))',
            gap: 14
          }}
        >
          {assets.map((asset) => {
            const risk = RISK_COLORS[asset.riskLevel] ?? RISK_COLORS.medium;
            const roles = asset.roles ?? [];
            return (
              <div
                key={asset.id}
                style={{
                  background: cardBg,
                  border: `1px solid ${border}`,
                  borderRadius: 14,
                  overflow: 'hidden',
                  boxShadow: isDark ? 'none' : '0 1px 3px rgba(15,23,42,0.06)'
                }}
              >
                <div style={{ position: 'relative', width: '100%', aspectRatio: '16 / 9', background: isDark ? '#000' : '#e2e8f0' }}>
                  {asset.imageUrl ? (
                    <img
                      src={asset.imageUrl}
                      alt={asset.hostname}
                      style={{ width: '100%', height: '100%', objectFit: 'cover' }}
                    />
                  ) : (
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', fontSize: 28, fontWeight: 700, color: muted }}>
                      {asset.id.slice(0, 2)}
                    </div>
                  )}
                  <span
                    style={{
                      position: 'absolute',
                      top: 10,
                      right: 10,
                      fontSize: 10,
                      fontWeight: 800,
                      letterSpacing: 0.5,
                      padding: '3px 8px',
                      borderRadius: 999,
                      background: risk.bg,
                      color: risk.fg
                    }}
                  >
                    {risk.label}
                  </span>
                </div>

                <div style={{ padding: 14 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div style={{ fontSize: 15, fontWeight: 700 }}>{asset.id}</div>
                    <div style={{ fontSize: 12, color: muted }}>risk {asset.riskScore}</div>
                  </div>
                  <div style={{ fontSize: 12, color: muted, marginTop: 2, wordBreak: 'break-all' }}>{asset.hostname}</div>

                  <div style={{ display: 'flex', gap: 8, marginTop: 10, fontSize: 11, color: muted, flexWrap: 'wrap' }}>
                    <span>{TYPE_LABEL[asset.type] ?? asset.type}</span>
                    <span>·</span>
                    <span>{asset.ip}</span>
                  </div>

                  <div style={{ fontSize: 11, color: muted, marginTop: 4 }}>{asset.os}</div>

                  <div style={{ display: 'flex', gap: 6, marginTop: 10, flexWrap: 'wrap' }}>
                    {roles.slice(0, 3).map((r) => (
                      <span
                        key={r}
                        style={{
                          fontSize: 10,
                          padding: '3px 7px',
                          borderRadius: 6,
                          background: isDark ? 'rgba(244,63,94,0.14)' : 'rgba(244,63,94,0.08)',
                          color: '#F43F5E',
                          fontWeight: 600
                        }}
                      >
                        {r}
                      </span>
                    ))}
                  </div>

                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 10,
                      borderTop: `1px solid ${border}`,
                      fontSize: 12,
                      fontWeight: 600,
                      color: asset.findingCount > 0 ? '#F43F5E' : muted
                    }}
                  >
                    {asset.findingCount} finding{asset.findingCount === 1 ? '' : 's'}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
