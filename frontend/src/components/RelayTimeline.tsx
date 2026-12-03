import React, { useState } from 'react';
import { RelayTrace, RelayHop } from '../api/types';
import {
  Clock,
  AlertTriangle,
  ShieldCheck,
  Server,
  ArrowDown,
  Table as TableIcon,
  GitCommit,
  Info,
} from 'lucide-react';

interface RelayTimelineProps {
  trace: RelayTrace;
}

export const RelayTimeline: React.FC<RelayTimelineProps> = ({ trace }) => {
  const [viewMode, setViewMode] = useState<'timeline' | 'table'>('timeline');

  if (!trace || !trace.hops || trace.hops.length === 0) {
    return (
      <div className="card" style={{ padding: '20px', textAlign: 'center', color: '#64748b' }}>
        No Received headers available to trace relay chain.
      </div>
    );
  }

  return (
    <div className="card" style={{ padding: '24px' }}>
      {/* Header and Controls */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: '16px',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <h3 style={{ fontSize: '15px', fontWeight: 600, margin: '0 0 4px', color: 'var(--text-main)' }}>
            Email Relay Trace & Hop Analysis ({trace.total_hops} Hops)
          </h3>
          <p style={{ fontSize: '12px', color: 'var(--text-muted)', margin: 0 }}>
            Sequential message transit from sender origin to edge receiving mail transfer agent (MTA).
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <button
            onClick={() => setViewMode(viewMode === 'timeline' ? 'table' : 'timeline')}
            className="btn btn-secondary"
            style={{ fontSize: '12px', padding: '5px 10px', display: 'flex', alignItems: 'center', gap: '5px' }}
            aria-label={`Switch to ${viewMode === 'timeline' ? 'accessible table' : 'vertical timeline'} view`}
          >
            {viewMode === 'timeline' ? (
              <>
                <TableIcon style={{ width: '14px', height: '14px' }} />
                <span>Screen Reader Table</span>
              </>
            ) : (
              <>
                <GitCommit style={{ width: '14px', height: '14px' }} />
                <span>Visual Timeline</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Forgery Caveat Warning Notice */}
      <div
        role="note"
        aria-label="Relay trust caveat"
        style={{
          padding: '10px 14px',
          borderRadius: '6px',
          backgroundColor: '#eff6ff',
          border: '1px solid #bfdbfe',
          color: '#1e3a8a',
          fontSize: '12px',
          display: 'flex',
          alignItems: 'center',
          gap: '8px',
          marginBottom: '20px',
        }}
      >
        <Info style={{ width: '16px', height: '16px', flexShrink: 0 }} />
        <span>{trace.forgery_caveat}</span>
      </div>

      {/* Visual Vertical Hop Timeline View */}
      {viewMode === 'timeline' ? (
        <div style={{ position: 'relative', paddingLeft: '16px' }}>
          {/* Vertical connecting line */}
          <div
            style={{
              position: 'absolute',
              left: '27px',
              top: '20px',
              bottom: '20px',
              width: '2px',
              backgroundColor: '#cbd5e1',
              zIndex: 1,
            }}
          />

          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            {trace.hops.map((hop: RelayHop, idx: number) => {
              const hasFlags =
                hop.flags.is_private_ip ||
                hop.flags.timestamp_out_of_order ||
                hop.flags.from_by_mismatch;

              return (
                <div
                  key={hop.hop_number}
                  style={{
                    position: 'relative',
                    zIndex: 2,
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '16px',
                  }}
                >
                  {/* Hop node circle indicator */}
                  <div
                    style={{
                      width: '24px',
                      height: '24px',
                      borderRadius: '50%',
                      backgroundColor: hop.is_earliest_reliable_public_ip
                        ? 'var(--primary-navy, #1e3a8a)'
                        : hasFlags
                        ? 'var(--warning-amber, #d97706)'
                        : '#ffffff',
                      border: `2px solid ${
                        hop.is_earliest_reliable_public_ip
                          ? 'var(--primary-navy, #1e3a8a)'
                          : hasFlags
                          ? 'var(--warning-amber, #d97706)'
                          : '#94a3b8'
                      }`,
                      color: hop.is_earliest_reliable_public_ip || hasFlags ? '#ffffff' : '#64748b',
                      fontSize: '11px',
                      fontWeight: 700,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      flexShrink: 0,
                      marginTop: '8px',
                    }}
                  >
                    {hop.hop_number}
                  </div>

                  {/* Hop Content Card */}
                  <div
                    style={{
                      flex: 1,
                      padding: '14px 16px',
                      borderRadius: '8px',
                      backgroundColor: hop.is_earliest_reliable_public_ip
                        ? '#f0fdf4'
                        : '#f8fafc',
                      border: `1px solid ${
                        hop.is_earliest_reliable_public_ip ? '#bbf7d0' : '#e2e8f0'
                      }`,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        marginBottom: '6px',
                        flexWrap: 'wrap',
                        gap: '6px',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-main)' }}>
                          Hop {hop.hop_number}
                        </span>
                        {hop.is_earliest_reliable_public_ip && (
                          <span
                            className="badge badge-success"
                            style={{
                              fontSize: '11px',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                            }}
                          >
                            <ShieldCheck style={{ width: '12px', height: '12px' }} />
                            Earliest Reliable Public IP
                          </span>
                        )}
                        {hop.flags.is_private_ip && (
                          <span className="badge badge-warning" style={{ fontSize: '10px' }}>
                            Private / Non-routable IP
                          </span>
                        )}
                        {hop.flags.timestamp_out_of_order && (
                          <span className="badge badge-danger" style={{ fontSize: '10px' }}>
                            Timestamp Out of Order
                          </span>
                        )}
                        {hop.flags.from_by_mismatch && (
                          <span className="badge badge-warning" style={{ fontSize: '10px' }}>
                            From/By Mismatch
                          </span>
                        )}
                      </div>

                      {hop.delay_seconds > 0 && (
                        <div
                          style={{
                            fontSize: '11px',
                            color: '#64748b',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '3px',
                          }}
                        >
                          <Clock style={{ width: '12px', height: '12px' }} />
                          <span>+{hop.delay_seconds}s delay</span>
                        </div>
                      )}
                    </div>

                    {/* Routing Details (From -> By) */}
                    <div style={{ fontSize: '12px', color: '#334155', marginBottom: '8px', lineHeight: 1.5 }}>
                      <div>
                        <strong>From:</strong> <code>{hop.from_host}</code>{' '}
                        {hop.defanged_ip && (
                          <span style={{ color: '#0369a1', fontWeight: 600 }}>
                            [{hop.defanged_ip}]
                          </span>
                        )}
                      </div>
                      <div>
                        <strong>By:</strong> <code>{hop.by_host}</code>
                      </div>
                    </div>

                    {/* Timestamp */}
                    {hop.timestamp_utc && (
                      <div style={{ fontSize: '11px', color: '#64748b' }}>
                        Timestamp (UTC): {new Date(hop.timestamp_utc).toUTCString()}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        /* Screen Reader Accessible Table Fallback */
        <div style={{ overflowX: 'auto' }}>
          <table
            className="data-table"
            style={{ width: '100%', fontSize: '12px', borderCollapse: 'collapse' }}
            aria-label="Email Relay Hops Table"
          >
            <thead>
              <tr style={{ backgroundColor: '#f8fafc', borderBottom: '1px solid #e2e8f0', textAlign: 'left' }}>
                <th style={{ padding: '8px 10px' }}>Hop #</th>
                <th style={{ padding: '8px 10px' }}>From Host</th>
                <th style={{ padding: '8px 10px' }}>By Host</th>
                <th style={{ padding: '8px 10px' }}>IP Address</th>
                <th style={{ padding: '8px 10px' }}>Delay</th>
                <th style={{ padding: '8px 10px' }}>Timestamp (UTC)</th>
                <th style={{ padding: '8px 10px' }}>Flags / Reliable</th>
              </tr>
            </thead>
            <tbody>
              {trace.hops.map((hop: RelayHop) => (
                <tr key={hop.hop_number} style={{ borderBottom: '1px solid #f1f5f9' }}>
                  <td style={{ padding: '8px 10px', fontWeight: 600 }}>{hop.hop_number}</td>
                  <td style={{ padding: '8px 10px' }}><code>{hop.from_host}</code></td>
                  <td style={{ padding: '8px 10px' }}><code>{hop.by_host}</code></td>
                  <td style={{ padding: '8px 10px' }}><code>{hop.defanged_ip || 'None'}</code></td>
                  <td style={{ padding: '8px 10px' }}>+{hop.delay_seconds}s</td>
                  <td style={{ padding: '8px 10px' }}>{hop.timestamp_utc || 'N/A'}</td>
                  <td style={{ padding: '8px 10px' }}>
                    {hop.is_earliest_reliable_public_ip && (
                      <span className="badge badge-success" style={{ marginRight: '4px' }}>
                        Earliest Reliable
                      </span>
                    )}
                    {hop.flags.is_private_ip && (
                      <span className="badge badge-warning">Private IP</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
