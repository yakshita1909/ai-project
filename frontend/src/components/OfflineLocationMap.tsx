import React, { useState } from 'react';
import {
  Globe,
  MapPin,
  AlertTriangle,
  Table as TableIcon,
  Info,
  Database,
  AlertCircle,
  HelpCircle,
} from 'lucide-react';
import { EvidenceItem, GeoStatus } from '../api/types';

interface LocationPoint {
  ip: string;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  accuracy_radius_km?: number;
  asn?: string;
  network_operator?: string;
  is_country_level?: boolean;
  label: string;
  source: string;
}

interface OfflineLocationMapProps {
  evidence: EvidenceItem[];
  geoStatus?: GeoStatus | null;
}

export const OfflineLocationMap: React.FC<OfflineLocationMapProps> = ({ evidence, geoStatus }) => {
  const [viewMode, setViewMode] = useState<'map' | 'table'>('map');
  const [showSetupGuideModal, setShowSetupGuideModal] = useState(false);

  // Extract location points from evidence items
  const locationPoints: LocationPoint[] = [];

  evidence.forEach((item) => {
    // Check if item has location data in raw_data or defanged_data
    const details = (item.raw_data || item.defanged_data || {}) as Record<string, any>;
    const ip = details.ip || details.public_ip;
    if (ip && (details.country || details.city || details.latitude !== undefined || details.longitude !== undefined)) {
      const lat = details.latitude !== undefined && details.latitude !== null ? Number(details.latitude) : undefined;
      const lon = details.longitude !== undefined && details.longitude !== null ? Number(details.longitude) : undefined;
      const accuracyRadius = details.accuracy_radius_km !== undefined && details.accuracy_radius_km !== null
        ? Number(details.accuracy_radius_km)
        : details.accuracy_radius !== undefined && details.accuracy_radius !== null
          ? Number(details.accuracy_radius)
          : undefined;

      const isCountryLevel = Boolean(
        details.is_country_level || !details.city || (accuracyRadius !== undefined && accuracyRadius > 500)
      );

      locationPoints.push({
        ip,
        country: details.country,
        country_code: details.country_code,
        region: details.region,
        city: details.city,
        latitude: lat,
        longitude: lon,
        accuracy_radius_km: accuracyRadius,
        asn: details.asn,
        network_operator: details.network_operator || details.isp,
        is_country_level: isCountryLevel,
        label: `${ip} (${details.city || details.country || 'Unknown location'})`,
        source: item.description,
      });
    }
  });

  // Determine state
  const rawState = geoStatus?.state;
  let currentState: 'OK' | 'NO_PUBLIC_IPS' | 'DB_NOT_CONFIGURED' | 'LOOKUP_FAILED' | 'PARTIAL' = 'OK';

  if (rawState) {
    currentState = rawState;
  } else if (locationPoints.length > 0) {
    currentState = 'OK';
  } else {
    // Default fallback when neither state nor points exist
    currentState = 'NO_PUBLIC_IPS';
  }

  const skippedCount = geoStatus?.private_or_reserved_skipped ?? 0;
  const ageWarning = Boolean(geoStatus?.database_age_warning);
  const caveatText = geoStatus?.caveat ||
    "Approximate network location. This comes from a GeoIP database that maps IP address ranges to likely network locations, not a physical device or GPS. It is never an individual person's location or physical address, and does not show whether the email sender was physically present there. Free GeoLite data does not detect VPNs, proxies, or relays, which may place the IP far from the user or mail server. A mail-server IP only shows where that server was hosted. Accuracy varies, especially at city level. Private and reserved addresses are not looked up. Source: not available";

  // Convert lat/long to SVG coordinates (Equirectangular projection on a 800x400 canvas)
  const projectCoordinates = (lat: number, lon: number) => {
    const x = ((lon + 180) / 360) * 800;
    const y = ((90 - lat) / 180) * 400;
    return { x, y };
  };

  // Convert accuracy radius in km to SVG circle radius
  const projectRadius = (radiusKm?: number) => {
    if (!radiusKm) return 10;
    // Earth circumference is ~40,075 km -> 800 SVG units width
    const svgUnits = (radiusKm / 40075) * 800;
    return Math.max(8, Math.min(65, svgUnits));
  };

  return (
    <div
      className="card geoip-card"
      style={{
        marginTop: '20px',
        padding: '20px',
        backgroundColor: '#ffffff',
        borderRadius: '8px',
        border: '1px solid #e2e8f0',
      }}
    >
      {/* Screen Reader Announcement for state changes */}
      <div role="status" aria-live="polite" className="sr-only" style={{ position: 'absolute', width: 1, height: 1, padding: 0, margin: -1, overflow: 'hidden', clip: 'rect(0, 0, 0, 0)', border: 0 }}>
        {currentState === 'DB_NOT_CONFIGURED' && "GeoIP database not configured. Locations can't be shown."}
        {currentState === 'NO_PUBLIC_IPS' && `No public IP addresses were found in this email's headers. ${skippedCount} private or reserved addresses were skipped.`}
        {currentState === 'LOOKUP_FAILED' && "GeoIP lookup failed for candidate public IP addresses."}
        {currentState === 'PARTIAL' && "Partial GeoIP analysis: some addresses could not be located."}
        {currentState === 'OK' && `GeoIP locations available for ${locationPoints.length} network address(es).`}
      </div>

      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: '12px',
          marginBottom: '16px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Globe size={18} color="#2563eb" aria-hidden="true" />
          <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 600, color: '#1e293b' }}>
            Offline Geographic Network Distribution
          </h3>
        </div>

        {currentState === 'OK' || currentState === 'PARTIAL' ? (
          <div style={{ display: 'flex', gap: '6px' }}>
            <button
              type="button"
              onClick={() => setViewMode('map')}
              style={{
                padding: '4px 10px',
                fontSize: '12px',
                fontWeight: 500,
                backgroundColor: viewMode === 'map' ? '#2563eb' : '#f1f5f9',
                color: viewMode === 'map' ? '#ffffff' : '#475569',
                border: 'none',
                borderRadius: '4px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
              }}
              aria-label="Switch to map view"
            >
              <Globe size={13} aria-hidden="true" />
              Map View
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              style={{
                padding: '4px 10px',
                fontSize: '12px',
                fontWeight: 500,
                backgroundColor: viewMode === 'table' ? '#2563eb' : '#f1f5f9',
                color: viewMode === 'table' ? '#ffffff' : '#475569',
                border: 'none',
                borderRadius: '4px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
              }}
              aria-label="Switch to accessible table view"
            >
              <TableIcon size={13} aria-hidden="true" />
              Accessible Table
            </button>
          </div>
        ) : null}
      </div>

      {/* Database Age Warning Banner (if older than 30 days) */}
      {ageWarning && (
        <div
          style={{
            padding: '10px 14px',
            backgroundColor: '#fef3c7',
            borderLeft: '4px solid #f59e0b',
            borderRadius: '4px',
            marginBottom: '14px',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            color: '#92400e',
          }}
        >
          <AlertCircle size={16} color="#d97706" style={{ flexShrink: 0 }} aria-hidden="true" />
          <span>
            <strong>Database Notice:</strong> GeoIP database is older than 30 days. Update it.
          </span>
        </div>
      )}

      {/* State 1: DB_NOT_CONFIGURED */}
      {currentState === 'DB_NOT_CONFIGURED' && (
        <div
          style={{
            padding: '28px 20px',
            textAlign: 'center',
            backgroundColor: '#f8fafc',
            borderRadius: '6px',
            border: '1px dashed #cbd5e1',
          }}
        >
          <Database size={32} color="#64748b" style={{ margin: '0 auto 12px' }} aria-hidden="true" />
          <h4 style={{ margin: '0 0 6px', fontSize: '14px', fontWeight: 600, color: '#334155' }}>
            GeoIP database not configured. Locations can't be shown.
          </h4>
          <p style={{ margin: '0 0 16px', fontSize: '13px', color: '#64748b' }}>
            The offline MaxMind database files have not been loaded or configured for this environment.
          </p>
          <button
            type="button"
            onClick={() => setShowSetupGuideModal(true)}
            style={{
              padding: '6px 14px',
              fontSize: '13px',
              fontWeight: 500,
              backgroundColor: '#2563eb',
              color: '#ffffff',
              border: 'none',
              borderRadius: '4px',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
            }}
          >
            <HelpCircle size={14} aria-hidden="true" />
            See the GeoIP setup guide
          </button>
        </div>
      )}

      {/* State 2: NO_PUBLIC_IPS */}
      {currentState === 'NO_PUBLIC_IPS' && (
        <div
          style={{
            padding: '24px 20px',
            textAlign: 'center',
            backgroundColor: '#f8fafc',
            borderRadius: '6px',
            border: '1px solid #e2e8f0',
          }}
        >
          <Info size={28} color="#3b82f6" style={{ margin: '0 auto 10px' }} aria-hidden="true" />
          <p style={{ margin: 0, fontSize: '13px', color: '#334155', fontWeight: 500 }}>
            No public IP addresses were found in this email's headers. {skippedCount} private or reserved addresses were skipped.
          </p>
          <p style={{ margin: '6px 0 0', fontSize: '12px', color: '#64748b' }}>
            Only publicly routable IPv4/IPv6 addresses are resolved for network infrastructure locations.
          </p>
        </div>
      )}

      {/* State 3: LOOKUP_FAILED */}
      {currentState === 'LOOKUP_FAILED' && (
        <div
          style={{
            padding: '20px',
            backgroundColor: '#fff1f2',
            border: '1px solid #fecdd3',
            borderRadius: '6px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
            <AlertTriangle size={18} color="#e11d48" aria-hidden="true" />
            <span style={{ fontSize: '14px', fontWeight: 600, color: '#9f1239' }}>
              GeoIP Lookup Incomplete
            </span>
            <span
              style={{
                marginLeft: 'auto',
                padding: '2px 8px',
                fontSize: '11px',
                fontWeight: 600,
                backgroundColor: '#ffe4e6',
                color: '#be123c',
                borderRadius: '4px',
              }}
            >
              Partial Analysis
            </span>
          </div>
          <p style={{ margin: 0, fontSize: '13px', color: '#be123c' }}>
            No result for candidate IP addresses extracted from delivery hops. Addresses may be unregistered or outside the current database range.
          </p>
        </div>
      )}

      {/* State 4 & 5: OK and PARTIAL */}
      {(currentState === 'OK' || currentState === 'PARTIAL') && (
        <>
          {/* Partial Analysis Marker if state is PARTIAL */}
          {currentState === 'PARTIAL' && (
            <div
              style={{
                padding: '10px 14px',
                backgroundColor: '#fffbeb',
                borderLeft: '4px solid #f59e0b',
                borderRadius: '4px',
                marginBottom: '14px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <AlertTriangle size={16} color="#d97706" aria-hidden="true" />
                <span style={{ fontSize: '13px', color: '#92400e', fontWeight: 500 }}>
                  Partial analysis: some candidate public IP addresses could not be matched in the database.
                </span>
              </div>
              <span
                style={{
                  padding: '2px 8px',
                  fontSize: '11px',
                  fontWeight: 600,
                  backgroundColor: '#fef3c7',
                  color: '#b45309',
                  borderRadius: '4px',
                }}
              >
                Partial Analysis
              </span>
            </div>
          )}

          {/* Shared Legal Caveat Box */}
          <div
            style={{
              padding: '12px 14px',
              backgroundColor: '#fffbeb',
              borderLeft: '4px solid #f59e0b',
              borderRadius: '4px',
              marginBottom: '16px',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '10px',
            }}
          >
            <AlertTriangle size={16} color="#d97706" style={{ marginTop: '2px', flexShrink: 0 }} aria-hidden="true" />
            <div style={{ fontSize: '12px', color: '#92400e', lineHeight: 1.5 }}>
              <p style={{ margin: 0 }}>
                {caveatText}
              </p>
            </div>
          </div>

          {viewMode === 'map' ? (
            <div style={{ position: 'relative', width: '100%', overflowX: 'auto' }}>
              <svg
                viewBox="0 0 800 400"
                style={{
                  width: '100%',
                  minWidth: '320px',
                  maxHeight: '380px',
                  backgroundColor: '#f1f5f9',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                }}
                aria-label="Offline World Map showing approximate network infrastructure"
              >
                {/* World Graticules / Grid lines */}
                <line x1="0" y1="200" x2="800" y2="200" stroke="#e2e8f0" strokeDasharray="4 4" />
                <line x1="400" y1="0" x2="400" y2="400" stroke="#e2e8f0" strokeDasharray="4 4" />

                {/* Offline World Continents Outline */}
                <g fill="#cbd5e1" stroke="#94a3b8" strokeWidth="0.75" opacity="0.8">
                  {/* North America */}
                  <path d="M 120 70 L 160 60 L 220 70 L 250 110 L 230 150 L 190 170 L 150 190 L 120 160 L 90 120 Z" />
                  {/* South America */}
                  <path d="M 220 200 L 260 210 L 280 260 L 250 330 L 220 340 L 210 270 L 200 230 Z" />
                  {/* Europe */}
                  <path d="M 390 80 L 440 70 L 470 90 L 450 130 L 400 140 L 380 110 Z" />
                  {/* Africa */}
                  <path d="M 380 150 L 450 150 L 480 200 L 460 280 L 420 310 L 380 260 L 360 190 Z" />
                  {/* Asia */}
                  <path d="M 470 70 L 620 60 L 690 100 L 680 170 L 610 190 L 530 180 L 480 140 Z" />
                  {/* Australia */}
                  <path d="M 640 250 L 710 250 L 730 300 L 670 320 L 630 280 Z" />
                  {/* Greenland & UK */}
                  <path d="M 280 40 L 330 40 L 320 70 L 270 70 Z" />
                  <path d="M 370 90 L 385 85 L 380 110 L 365 105 Z" />
                </g>

                {/* Render Accuracy Radiuses and Location Centers */}
                {locationPoints.map((pt, idx) => {
                  if (pt.latitude === undefined || pt.longitude === undefined) {
                    return null;
                  }
                  const { x, y } = projectCoordinates(pt.latitude, pt.longitude);
                  const circleRadius = projectRadius(pt.accuracy_radius_km);

                  return (
                    <g key={idx}>
                      {pt.is_country_level ? (
                        // Country Level Highlight: wide shaded regional boundary
                        <g>
                          <circle
                            cx={x}
                            cy={y}
                            r={Math.max(circleRadius, 40)}
                            fill="#f59e0b"
                            fillOpacity={0.2}
                            stroke="#d97706"
                            strokeWidth={1.5}
                            strokeDasharray="4 2"
                          />
                          <rect
                            x={x - 42}
                            y={y - 12}
                            width={84}
                            height={18}
                            rx={4}
                            fill="#d97706"
                            opacity={0.9}
                          />
                          <text
                            x={x}
                            y={y}
                            fill="#ffffff"
                            fontSize="9"
                            fontWeight="bold"
                            textAnchor="middle"
                            dominantBaseline="middle"
                          >
                            Country Level
                          </text>
                        </g>
                      ) : (
                        // City Level with Accuracy Radius
                        <g>
                          <circle
                            cx={x}
                            cy={y}
                            r={circleRadius}
                            fill="#3b82f6"
                            fillOpacity={0.25}
                            stroke="#2563eb"
                            strokeWidth={1.5}
                          />
                          <circle cx={x} cy={y} r={4} fill="#1d4ed8" stroke="#ffffff" strokeWidth={1.5} />
                        </g>
                      )}
                      <title>{`${pt.ip} - ${pt.city || pt.country || 'Unknown'} (Accuracy Radius: ${pt.accuracy_radius_km ?? 'N/A'} km)`}</title>
                    </g>
                  );
                })}
              </svg>
              <div
                style={{
                  marginTop: '8px',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: '11px',
                  color: '#64748b',
                }}
              >
                <span>Offline projection: sized circles indicate estimated accuracy radius in kilometers.</span>
                <span>100% offline (no external tiles)</span>
              </div>
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table
                style={{
                  width: '100%',
                  borderCollapse: 'collapse',
                  fontSize: '13px',
                  textAlign: 'left',
                }}
              >
                <thead>
                  <tr style={{ backgroundColor: '#f8fafc', borderBottom: '2px solid #e2e8f0' }}>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>IP Address</th>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>Country</th>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>City / Region</th>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>Coordinates</th>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>Accuracy Radius</th>
                    <th style={{ padding: '8px 12px', fontWeight: 600, color: '#475569' }}>Network Operator</th>
                  </tr>
                </thead>
                <tbody>
                  {locationPoints.map((pt, idx) => (
                    <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                      <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: '#1e293b' }}>
                        {pt.ip}
                      </td>
                      <td style={{ padding: '8px 12px', color: '#334155' }}>
                        {pt.country || 'N/A'}
                      </td>
                      <td style={{ padding: '8px 12px', color: '#334155' }}>
                        {pt.is_country_level ? (
                          <span style={{ fontStyle: 'italic', color: '#64748b' }}>Country level only</span>
                        ) : (
                          [pt.city, pt.region].filter(Boolean).join(', ') || 'N/A'
                        )}
                      </td>
                      <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: '#64748b' }}>
                        {pt.latitude !== undefined && pt.longitude !== undefined
                          ? `${pt.latitude.toFixed(2)}, ${pt.longitude.toFixed(2)}`
                          : 'N/A'}
                      </td>
                      <td style={{ padding: '8px 12px', color: '#334155' }}>
                        {pt.accuracy_radius_km !== undefined ? `${pt.accuracy_radius_km} km` : 'Unknown'}
                      </td>
                      <td style={{ padding: '8px 12px', color: '#334155' }}>
                        {pt.network_operator ? `${pt.network_operator} (${pt.asn || 'ASN unknown'})` : pt.asn || 'N/A'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* Setup Guide Modal */}
      {showSetupGuideModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="setup-guide-title"
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.5)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: '20px',
          }}
        >
          <div
            style={{
              backgroundColor: '#ffffff',
              borderRadius: '8px',
              maxWidth: '520px',
              width: '100%',
              padding: '24px',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.1)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Database size={20} color="#2563eb" aria-hidden="true" />
                <h3 id="setup-guide-title" style={{ margin: 0, fontSize: '16px', fontWeight: 600, color: '#1e293b' }}>
                  GeoIP Database Setup Guide
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowSetupGuideModal(false)}
                style={{
                  border: 'none',
                  background: 'none',
                  fontSize: '18px',
                  color: '#64748b',
                  cursor: 'pointer',
                }}
                aria-label="Close setup guide"
              >
                &times;
              </button>
            </div>

            <div style={{ fontSize: '13px', color: '#475569', lineHeight: 1.6 }}>
              <p style={{ margin: '0 0 12px' }}>
                This platform utilizes local, offline MaxMind GeoLite2 databases to resolve approximate network locations without external API calls or telemetry.
              </p>

              <ol style={{ paddingLeft: '20px', margin: '0 0 16px' }}>
                <li style={{ marginBottom: '8px' }}>
                  Download the official binary <strong>GeoLite2-City.mmdb</strong> and <strong>GeoLite2-ASN.mmdb</strong> files from MaxMind.
                </li>
                <li style={{ marginBottom: '8px' }}>
                  Place the downloaded files in the platform's local data directory under <code>data/geoip/</code>.
                </li>
                <li style={{ marginBottom: '8px' }}>
                  Ensure the <code>maxminddb</code> reader package is installed in the application Python environment.
                </li>
                <li>
                  Restart the application or run <code>python scripts/manage.py geoip-info</code> to inspect database validity.
                </li>
              </ol>

              <p style={{ margin: '0 0 12px', fontSize: '12px', color: '#64748b' }}>
                Note: Under the MaxMind GeoLite2 license, databases must be refreshed at least once every 30 days.
              </p>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '16px' }}>
              <button
                type="button"
                onClick={() => setShowSetupGuideModal(false)}
                style={{
                  padding: '8px 16px',
                  backgroundColor: '#2563eb',
                  color: '#ffffff',
                  border: 'none',
                  borderRadius: '4px',
                  fontSize: '13px',
                  fontWeight: 500,
                  cursor: 'pointer',
                }}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
