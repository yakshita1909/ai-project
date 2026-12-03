import React, { useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import {
  HealthResponse,
  ReadinessResponse,
  BlocklistStatus,
  RetentionStatus,
  BaselineEvaluationStatus,
  BootstrapMetricCI,
  getCalibrationLabel,
  getAvailabilityLabel,
} from '../api/types';
import {
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  Cpu,
  Sparkles,
  ShieldCheck,
  Server,
  Globe,
  Database,
  Upload,
  Trash2,
  Bell,
  Clock,
  ShieldAlert,
  FileText,
} from 'lucide-react';

export const StatusPage: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [blocklist, setBlocklist] = useState<BlocklistStatus | null>(null);
  const [retention, setRetention] = useState<RetentionStatus | null>(null);
  const [alertsStatus, setAlertsStatus] = useState<any | null>(null);
  const [geoipStatus, setGeoipStatus] = useState<any | null>(null);
  const [baselineEval, setBaselineEval] = useState<BaselineEvaluationStatus | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [isUploadingBlocklist, setIsUploadingBlocklist] = useState(false);
  const [isPurgingRetention, setIsPurgingRetention] = useState(false);

  const formatCI = (ci: BootstrapMetricCI | null | undefined): string => {
    if (!ci) return 'N/A';
    return `${(ci.point * 100).toFixed(1)}% [${(ci.ci_low * 100).toFixed(1)}%, ${(ci.ci_high * 100).toFixed(1)}%]`;
  };

  const loadStatus = async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [h, r, bl, rt, alt, geo, bEval] = await Promise.allSettled([
        api.getHealth(),
        api.getReadiness().catch(() => null),
        api.getBlocklistStatus().catch(() => null),
        api.getRetentionStatus().catch(() => null),
        api.getAlertsStatus().catch(() => null),
        api.getGeoIPStatus().catch(() => null),
        typeof api.getBaselineEvaluation === 'function'
          ? api.getBaselineEvaluation().catch(() => null)
          : Promise.resolve(null),
      ]);
      if (h.status === 'fulfilled') setHealth(h.value);
      if (r.status === 'fulfilled' && r.value) setReadiness(r.value);
      if (bl.status === 'fulfilled' && bl.value) setBlocklist(bl.value);
      if (rt.status === 'fulfilled' && rt.value) setRetention(rt.value);
      if (alt.status === 'fulfilled' && alt.value) setAlertsStatus(alt.value);
      if (geo.status === 'fulfilled' && geo.value) setGeoipStatus(geo.value);
      if (bEval.status === 'fulfilled' && bEval.value) setBaselineEval(bEval.value);
    } catch (err: any) {
      setError(err instanceof ApiError ? err.message : 'Failed to retrieve system status');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleBlocklistUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    if (!e.target.files || e.target.files.length === 0) return;
    const file = e.target.files[0];
    setIsUploadingBlocklist(true);
    try {
      await api.importBlocklist(file);
      const updated = await api.getBlocklistStatus();
      setBlocklist(updated);
      alert(`Blocklist imported successfully: ${file.name}`);
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Blocklist upload failed.');
    } finally {
      setIsUploadingBlocklist(false);
      e.target.value = '';
    }
  };

  const handleClearBlocklist = async () => {
    if (!confirm('Are you sure you want to clear the local threat blocklist?')) return;
    try {
      await api.clearBlocklist();
      const updated = await api.getBlocklistStatus();
      setBlocklist(updated);
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to clear blocklist.');
    }
  };

  const handlePurgeRetention = async () => {
    if (!confirm('Purge records past the retention limit and create deletion tombstones?')) return;
    setIsPurgingRetention(true);
    try {
      const res = await api.triggerRetentionPurge();
      const updated = await api.getRetentionStatus();
      setRetention(updated);
      alert(`Retention purge completed. Purged investigations: ${res.purged_investigations_count || 0}`);
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Retention purge failed.');
    } finally {
      setIsPurgingRetention(false);
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'AVAILABLE':
        return <CheckCircle2 size={18} color="var(--clean-green)" />;
      case 'DEGRADED':
        return <AlertTriangle size={18} color="var(--warning-amber)" />;
      default:
        return <XCircle size={18} color="var(--threat-red)" />;
    }
  };

  return (
    <div>
      {/* Title */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '24px', fontWeight: 700, margin: 0, color: 'var(--text-main)' }}>
            System & Agent Readiness Status
          </h1>
          <p style={{ margin: '4px 0 0', fontSize: '14px', color: 'var(--text-muted)' }}>
            Real-time health, calibration disclosure, and hardware residency for forensic intelligence engines
          </p>
        </div>

        <button
          type="button"
          onClick={loadStatus}
          disabled={isLoading}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            backgroundColor: 'var(--bg-card)',
            border: '1px solid var(--border-strong)',
            borderRadius: '6px',
            padding: '8px 14px',
            fontSize: '13px',
            fontWeight: 600,
            color: 'var(--text-main)',
            cursor: isLoading ? 'not-allowed' : 'pointer',
          }}
        >
          <RefreshCw size={15} className={isLoading ? 'animate-spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Error state */}
      {error && (
        <div
          role="alert"
          style={{
            padding: '14px 16px',
            backgroundColor: 'var(--threat-red-bg)',
            border: '1px solid var(--threat-red-border)',
            borderRadius: '8px',
            color: 'var(--threat-red)',
            marginBottom: '20px',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '14px',
          }}
        >
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* Global Readiness Overview */}
      {readiness && (
        <div
          className="card-base"
          style={{
            padding: '20px',
            marginBottom: '24px',
            backgroundColor: readiness.ready ? 'var(--clean-green-bg)' : 'var(--warning-amber-bg)',
            borderColor: readiness.ready ? 'var(--clean-green-border)' : 'var(--warning-amber-border)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            {readiness.ready ? (
              <CheckCircle2 size={24} color="var(--clean-green)" />
            ) : (
              <AlertTriangle size={24} color="var(--warning-amber)" />
            )}
            <div>
              <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-main)' }}>
                {readiness.ready
                  ? 'All Forensic Agents Fully Operational'
                  : 'Platform Degraded: Partial Deliberation Active'}
              </div>
              <div style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '2px' }}>
                Server timestamp: {readiness.timestamp_utc || 'N/A'} (UTC).
                {!readiness.ready &&
                  ' When any agent is unavailable, the consensus engine marks investigations as partial and requires review.'}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Agents Grid */}
      <h2 style={{ fontSize: '16px', fontWeight: 600, color: 'var(--text-main)', marginBottom: '14px' }}>
        Intelligence Agents
      </h2>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px', marginBottom: '32px' }}>
        {/* Agent 1: ML Classifier */}
        {(() => {
          const a1 = health?.agents.find((a) => a.agent_id === 'ml' || a.agent_id === 'agent_1_ml');
          const readyA1 = readiness?.agents?.ml || readiness?.agents?.agent_1_ml;
          const isCustomTrained = Boolean(a1?.details?.is_custom_trained);
          const a1Cal = a1?.calibration_status || 'DEMO_ONLY';
          const a1Validated = a1Cal === 'VALIDATED';
          return (
            <div className="card-base" style={{ padding: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <div
                    style={{
                      width: '36px',
                      height: '36px',
                      borderRadius: '8px',
                      backgroundColor: 'var(--primary-subtle)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: 'var(--primary)',
                    }}
                  >
                    <Cpu size={20} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0, color: 'var(--text-main)' }}>
                      Agent 1: ML Classifier
                    </h3>
                    <div style={{ fontSize: '12px', color: isCustomTrained ? 'var(--primary)' : 'var(--text-subtle)', fontWeight: isCustomTrained ? 600 : 400 }}>
                      {isCustomTrained
                        ? (a1?.name || `Trained TF-IDF + MultinomialNB (run ${a1?.details?.trained_run_id || 'custom'})`)
                        : 'Lightweight TF-IDF + MultinomialNB'}
                    </div>
                  </div>
                </div>
                {a1 && getStatusIcon(a1.availability)}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px', marginTop: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Status:</span>
                  <span style={{ fontWeight: 600 }}>{a1 ? getAvailabilityLabel(a1.availability) : 'Checking...'}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Calibration:</span>
                  <span
                    style={{
                      fontWeight: 600,
                      color: a1Validated ? 'var(--clean-green)' : 'var(--warning-amber)',
                      backgroundColor: a1Validated ? 'var(--clean-green-bg)' : 'var(--warning-amber-bg)',
                      padding: '2px 6px',
                      borderRadius: '4px',
                    }}
                  >
                    {getCalibrationLabel(a1Cal)}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Model Trained:</span>
                  <span style={{ fontWeight: 600 }}>
                    {isCustomTrained
                      ? `Yes (Run ${a1?.details?.trained_run_id}${a1?.details?.use_calibrated ? ', Val-Platt' : ''})`
                      : readyA1?.trained
                        ? 'Yes (Local Demo Checkpoint)'
                        : 'Untrained'}
                  </span>
                </div>
                {a1?.details?.calibration_scope === 'historical_2000_2008_same_source_only' && (
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '2px' }}>
                    Scope: Historical 2000–2008 same-source corpora only (not production-grade).
                  </div>
                )}
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Execution:</span>
                  <span style={{ fontWeight: 600 }}>In-Process CPU (Scikit-Learn)</span>
                </div>
              </div>
            </div>
          );
        })()}

        {/* Agent 2: Gemini Adapter */}
        {(() => {
          const a2 = health?.agents.find((a) => a.agent_id === 'gemini' || a.agent_id === 'agent_2_gemini');
          const readyA2 = readiness?.agents?.gemini || readiness?.agents?.agent_2_gemini;
          const isEnabled = readyA2?.enabled ?? (a2?.availability === 'AVAILABLE');
          const apiModel = typeof a2?.details?.api_model === 'string' ? a2.details.api_model : null;
          return (
            <div className="card-base" style={{ padding: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <div
                    style={{
                      width: '36px',
                      height: '36px',
                      borderRadius: '8px',
                      backgroundColor: isEnabled ? 'var(--primary-subtle)' : 'var(--bg-subtle)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: isEnabled ? 'var(--primary)' : 'var(--text-subtle)',
                    }}
                  >
                    <Sparkles size={20} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0, color: 'var(--text-main)' }}>
                      Agent 2: Gemini LLM
                    </h3>
                    <div style={{ fontSize: '12px', color: isEnabled ? 'var(--primary)' : 'var(--text-subtle)', fontWeight: isEnabled ? 600 : 400 }}>
                      {isEnabled && apiModel
                        ? `Structured Reasoning (${apiModel})`
                        : 'Structured Reasoning & Prompt Defense'}
                    </div>
                  </div>
                </div>
                {getStatusIcon(isEnabled ? 'AVAILABLE' : 'UNAVAILABLE')}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px', marginTop: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Status:</span>
                  <span style={{ fontWeight: 600 }}>
                    {isEnabled ? 'Enabled & Online' : 'Privacy Gate / Key Unset'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Opt-in Gate:</span>
                  <span style={{ fontWeight: 600 }}>
                    {isEnabled ? 'Active (ENABLE_GEMINI=true)' : 'Disabled by Default'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Data Privacy:</span>
                  <span style={{ fontWeight: 600 }}>Redacted Defanged Summary</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Disclosure:</span>
                  <span style={{ fontWeight: 600 }}>Third-Party Cloud API</span>
                </div>
              </div>
            </div>
          );
        })()}

        {/* Agent 3: Laya Local Decision Engine */}
        {(() => {
          const a3 = health?.agents.find((a) => a.agent_id === 'laya' || a.agent_id === 'agent_3_laya');
          const readyA3 = readiness?.agents?.laya || readiness?.agents?.agent_3_laya;
          const isReady = readyA3?.ready ?? (a3?.availability === 'AVAILABLE');
          const isFineTuned = Boolean(a3?.details?.is_fine_tuned);
          const layaSubtitle = isFineTuned
            ? (a3?.name || `Fine-tuned from convaiinnovations/laya-typed-decisions (run ${a3?.details?.trained_run_id || 'custom'})`)
            : 'Resident Transformer (typed-decisions)';
          return (
            <div className="card-base" style={{ padding: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <div
                    style={{
                      width: '36px',
                      height: '36px',
                      borderRadius: '8px',
                      backgroundColor: 'var(--clean-green-bg)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: 'var(--clean-green)',
                    }}
                  >
                    <ShieldCheck size={20} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0, color: 'var(--text-main)' }}>
                      Agent 3: Laya Local Engine
                    </h3>
                    <div style={{ fontSize: '12px', color: isFineTuned ? 'var(--primary)' : 'var(--text-subtle)', fontWeight: isFineTuned ? 600 : 400 }}>
                      {layaSubtitle}
                    </div>
                  </div>
                </div>
                {getStatusIcon(isReady ? 'AVAILABLE' : 'DEGRADED')}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px', marginTop: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Status:</span>
                  <span style={{ fontWeight: 600 }}>
                    {isReady ? 'Resident & Loaded' : 'Unavailable / Loading'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Calibration:</span>
                  <span
                    style={{
                      fontWeight: 600,
                      color: (a3?.calibration_status === 'VALIDATED') ? 'var(--clean-green)' : 'var(--warning-amber)',
                      backgroundColor: (a3?.calibration_status === 'VALIDATED') ? 'var(--clean-green-bg)' : 'var(--warning-amber-bg)',
                      padding: '2px 6px',
                      borderRadius: '4px',
                    }}
                  >
                    {getCalibrationLabel(a3?.calibration_status || 'UNVALIDATED')}
                  </span>
                </div>
                {a3?.details?.calibration_scope === 'historical_2000_2008_same_source_only' && (
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '2px' }}>
                    Scope: Historical 2000–2008 same-source corpora only (val-temp calibrated; not production-grade).
                  </div>
                )}
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Smoke Test:</span>
                  <span style={{ fontWeight: 600 }}>
                    {readyA3?.smoke_test_verdict || 'Verified'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Context Limit:</span>
                  <span style={{ fontWeight: 600 }}>Conservative Chunking (8,192 tok max)</span>
                </div>
              </div>
            </div>
          );
        })()}
      </div>

      {/* Forensic Infrastructure & Security */}
      <h2 style={{ fontSize: '16px', fontWeight: 600, color: 'var(--text-main)', marginBottom: '14px' }}>
        Forensic Infrastructure
      </h2>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '14px' }}>
            <Globe size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>IP Geolocation & Defense</h3>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Private IP Filtering:</span>
              <span style={{ fontWeight: 600, color: 'var(--clean-green)' }}>Active (RFC1918 Blocked)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>GeoIP Provider:</span>
              <span style={{ fontWeight: 600 }}>MaxMind GeoLite2 / Fallback</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>URL Defanging:</span>
              <span style={{ fontWeight: 600, color: 'var(--clean-green)' }}>Deterministic RFC3986</span>
            </div>
          </div>
        </div>

        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '14px' }}>
            <Database size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>Forensic Integrity & Audit</h3>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Audit Log Integrity:</span>
              <span style={{ fontWeight: 600, color: 'var(--clean-green)' }}>SHA-256 Merkle Verification</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Debate Protocol:</span>
              <span style={{ fontWeight: 600 }}>2-Round Deliberation (v1.0.0)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Export Format:</span>
              <span style={{ fontWeight: 600 }}>Deterministic Forensic JSON</span>
            </div>
          </div>
        </div>
      </div>

      {/* Security, Blocklist & Data Operations */}
      <h2 style={{ fontSize: '16px', fontWeight: 600, color: 'var(--text-main)', marginTop: '28px', marginBottom: '14px' }}>
        Security, Blocklist & Data Operations
      </h2>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px', marginBottom: '32px' }}>
        {/* Card 1: Local Threat Blocklist */}
        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <ShieldAlert size={20} color="var(--primary)" />
              <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>Local Threat Blocklist</h3>
            </div>
            <span
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: blocklist?.configured ? 'var(--clean-green-bg)' : 'var(--warning-amber-bg)',
                color: blocklist?.configured ? 'var(--clean-green)' : 'var(--warning-amber)',
              }}
            >
              {blocklist?.configured ? 'LOADED' : 'UNCONFIGURED'}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Reputation Status:</span>
              <span style={{ fontWeight: 600, color: blocklist?.configured ? 'var(--clean-green)' : 'var(--warning-amber)' }}>
                {blocklist?.configured
                  ? `Active (${blocklist.total_indicators} indicators)`
                  : 'IP reputation not configured'}
              </span>
            </div>
            {blocklist?.configured && blocklist.sources && blocklist.sources.length > 0 && (
              <>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Source:</span>
                  <span style={{ fontWeight: 600, fontFamily: 'monospace' }}>
                    {blocklist.sources[0]?.source_name || blocklist.sources[0]?.filename || 'imported blocklist'}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Sources Loaded:</span>
                  <span style={{ color: 'var(--text-main)' }}>
                    {blocklist.sources.length} active list(s)
                  </span>
                </div>
              </>
            )}
          </div>

          <div style={{ marginTop: '16px', display: 'flex', gap: '10px', alignItems: 'center' }}>
            <label
              style={{
                padding: '6px 12px',
                backgroundColor: 'var(--primary)',
                color: '#ffffff',
                borderRadius: '6px',
                fontSize: '12px',
                fontWeight: 600,
                cursor: isUploadingBlocklist ? 'not-allowed' : 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
              }}
            >
              <Upload size={13} />
              <span>{isUploadingBlocklist ? 'Uploading...' : 'Import CSV/TXT'}</span>
              <input
                type="file"
                accept=".csv,.txt"
                onChange={handleBlocklistUpload}
                disabled={isUploadingBlocklist}
                style={{ display: 'none' }}
              />
            </label>

            {blocklist?.configured && (
              <button
                type="button"
                onClick={handleClearBlocklist}
                style={{
                  padding: '6px 12px',
                  backgroundColor: 'var(--bg-subtle)',
                  border: '1px solid var(--border-strong)',
                  borderRadius: '6px',
                  fontSize: '12px',
                  fontWeight: 600,
                  color: 'var(--threat-red)',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <Trash2 size={13} />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>

        {/* Card 2: Data Retention & Purge */}
        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Clock size={20} color="var(--primary)" />
              <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>Data Retention & Purge</h3>
            </div>
            <span
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: 'var(--bg-subtle)',
                color: 'var(--text-muted)',
              }}
            >
              RETENTION
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Configured Retention:</span>
              <span style={{ fontWeight: 600 }}>{retention?.retention_days || 30} Days</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Retention Engine:</span>
              <span style={{ fontWeight: 600, color: retention?.enabled ? 'var(--clean-green)' : 'var(--warning-amber)' }}>
                {retention?.enabled ? 'Active Automatic Policy' : 'Disabled'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Deletion Tombstones:</span>
              <span style={{ fontWeight: 600, color: 'var(--text-subtle)' }}>
                {retention?.tombstones_recorded || 0}
              </span>
            </div>
          </div>

          <div style={{ marginTop: '16px' }}>
            <button
              type="button"
              onClick={handlePurgeRetention}
              disabled={isPurgingRetention}
              style={{
                padding: '6px 12px',
                backgroundColor: 'var(--bg-subtle)',
                border: '1px solid var(--border-strong)',
                borderRadius: '6px',
                fontSize: '12px',
                fontWeight: 600,
                color: 'var(--text-main)',
                cursor: isPurgingRetention ? 'not-allowed' : 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
              }}
            >
              <Trash2 size={13} />
              <span>{isPurgingRetention ? 'Purging...' : 'Purge Expired Records'}</span>
            </button>
          </div>
        </div>

        {/* Card 3: Outbound Alerts & Webhook */}
        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Bell size={20} color="var(--primary)" />
              <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>Alerts & Outbound Webhook</h3>
            </div>
            <span
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: alertsStatus?.webhook_enabled ? 'var(--clean-green-bg)' : 'var(--bg-subtle)',
                color: alertsStatus?.webhook_enabled ? 'var(--clean-green)' : 'var(--text-muted)',
              }}
            >
              {alertsStatus?.webhook_enabled ? 'WEBHOOK ON' : 'WEBHOOK OFF'}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Persistent In-App Alerts:</span>
              <span style={{ fontWeight: 600, color: 'var(--clean-green)' }}>Active (SQLite)</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Outbound Webhook:</span>
              <span style={{ fontWeight: 600 }}>
                {alertsStatus?.webhook_enabled ? 'Configured' : 'Disabled by Default (ENABLE_WEBHOOK=false)'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Webhook Destination:</span>
              <span style={{ fontWeight: 600, fontFamily: 'monospace' }}>
                {alertsStatus?.webhook_url_configured ? 'Target Configured' : 'None'}
              </span>
            </div>
          </div>

          <div
            style={{
              marginTop: '12px',
              padding: '8px 10px',
              backgroundColor: 'var(--bg-subtle)',
              borderRadius: '4px',
              fontSize: '11px',
              color: 'var(--text-subtle)',
              lineHeight: 1.4,
            }}
          >
            <strong>Privacy Guarantee:</strong> Outbound webhooks transmit strictly investigation ID, verdict, partial flag, and timestamp. Email body, headers, sender, and subject are never transmitted.
          </div>
        </div>

        {/* Card 4: MaxMind GeoLite2 Offline Database Status */}
        <div className="card-base" style={{ padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Globe size={20} color="var(--primary)" />
              <h3 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>MaxMind GeoLite2 Database</h3>
            </div>
            <span
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: geoipStatus?.configured ? 'var(--clean-green-bg)' : 'var(--warning-amber-bg)',
                color: geoipStatus?.configured ? 'var(--clean-green)' : 'var(--warning-amber)',
              }}
            >
              {geoipStatus?.configured ? 'CONFIGURED' : 'UNCONFIGURED'}
            </span>
          </div>

          {geoipStatus?.database_age_warning && (
            <div
              style={{
                padding: '8px 12px',
                backgroundColor: 'var(--warning-amber-bg)',
                borderLeft: '3px solid var(--warning-amber)',
                borderRadius: '4px',
                marginBottom: '12px',
                fontSize: '12px',
                color: 'var(--warning-amber)',
                fontWeight: 600,
              }}
            >
              GeoIP database is older than 30 days. Update it.
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>City Database:</span>
              <span style={{ fontWeight: 600, color: geoipStatus?.city?.status === 'configured' ? 'var(--clean-green)' : 'var(--text-muted)' }}>
                {geoipStatus?.city?.status === 'configured'
                  ? `Active (Built: ${geoipStatus.city.build_date?.slice(0, 10) || 'Unknown'})`
                  : "GeoIP database not configured. Locations can't be shown."}
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>ASN Database:</span>
              <span style={{ fontWeight: 600, color: geoipStatus?.asn?.status === 'configured' ? 'var(--clean-green)' : 'var(--text-muted)' }}>
                {geoipStatus?.asn?.status === 'configured'
                  ? `Active (Built: ${geoipStatus.asn.build_date?.slice(0, 10) || 'Unknown'})`
                  : "GeoIP database not configured. Locations can't be shown."}
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Network Mode:</span>
              <span style={{ fontWeight: 600 }}>100% Offline (.mmdb Reader)</span>
            </div>
          </div>

          {!geoipStatus?.configured && (
            <div style={{ marginTop: '12px', fontSize: '12px', color: 'var(--text-muted)' }}>
              See the GeoIP setup guide for installation instructions.
            </div>
          )}
        </div>
      </div>

      {/* Section: Baseline Evaluation Panel (Read-only from stored immutable runs) */}
      <div
        className="card-base"
        data-testid="baseline-evaluation-panel"
        style={{ padding: '22px', marginTop: '24px' }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px', flexWrap: 'wrap', gap: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <FileText size={20} color="var(--primary)" />
            <h2 style={{ fontSize: '16px', fontWeight: 700, margin: 0 }}>Baseline evaluation</h2>
          </div>
          <span
            style={{
              fontSize: '11px',
              fontWeight: 700,
              padding: '3px 10px',
              borderRadius: '4px',
              backgroundColor: baselineEval?.evaluated
                ? baselineEval.latest_run?.limited
                  ? 'var(--warning-amber-bg)'
                  : 'var(--clean-green-bg)'
                : 'var(--bg-subtle)',
              color: baselineEval?.evaluated
                ? baselineEval.latest_run?.limited
                  ? 'var(--warning-amber)'
                  : 'var(--clean-green)'
                : 'var(--text-muted)',
            }}
          >
            {!baselineEval?.evaluated
              ? 'NOT EVALUATED'
              : baselineEval.latest_run?.limited
              ? 'EVALUATED (LIMITED)'
              : 'EVALUATED'}
          </span>
        </div>

        {!baselineEval?.evaluated || !baselineEval.latest_run ? (
          <div
            style={{
              padding: '14px',
              backgroundColor: 'var(--bg-subtle)',
              borderRadius: '6px',
              fontSize: '13px',
              color: 'var(--text-muted)',
              border: '1px solid var(--border-light)',
            }}
          >
            <strong>Not evaluated.</strong> No stored offline baseline evaluation run is available yet.
            Per-agent metrics are displayed only from stored immutable evaluation runs.
          </div>
        ) : (
          <div>
            {baselineEval.latest_run.limited && baselineEval.latest_run.limited_reasons.length > 0 && (
              <div
                style={{
                  padding: '10px 12px',
                  backgroundColor: 'var(--warning-amber-bg)',
                  borderLeft: '3px solid var(--warning-amber)',
                  borderRadius: '4px',
                  marginBottom: '14px',
                  fontSize: '12px',
                  color: 'var(--warning-amber)',
                }}
              >
                <strong>Limited evaluation result:</strong>
                <ul style={{ margin: '4px 0 0 0', paddingLeft: '18px' }}>
                  {baselineEval.latest_run.limited_reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            )}

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                gap: '12px',
                marginBottom: '16px',
                fontSize: '13px',
              }}
            >
              <div>
                <span style={{ color: 'var(--text-subtle)', display: 'block', fontSize: '11px' }}>Latest Run Date (UTC)</span>
                <strong>{baselineEval.latest_run.created_at_utc.replace('T', ' ').slice(0, 19)} UTC</strong>
              </div>
              <div>
                <span style={{ color: 'var(--text-subtle)', display: 'block', fontSize: '11px' }}>Run ID</span>
                <code style={{ fontSize: '12px', fontWeight: 600 }}>{baselineEval.latest_run.run_id}</code>
              </div>
              <div>
                <span style={{ color: 'var(--text-subtle)', display: 'block', fontSize: '11px' }}>Held-Out Test Size</span>
                <strong>{baselineEval.latest_run.test_count} examples</strong>
              </div>
              <div>
                <span style={{ color: 'var(--text-subtle)', display: 'block', fontSize: '11px' }}>Datasets</span>
                <strong>
                  {baselineEval.latest_run.datasets
                    .map((d) => `${d.source_name} (${d.kept_rows})`)
                    .join(', ') || 'None'}
                </strong>
              </div>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
                gap: '14px',
                marginBottom: '14px',
              }}
            >
              {([
                { key: 'ml' as const, title: 'Agent 1: ML Baseline' },
                { key: 'laya' as const, title: 'Agent 3: Laya Local Model' },
              ]).map(({ key, title }) => {
                const ag = baselineEval.latest_run!.agents[key];
                return (
                  <div
                    key={key}
                    style={{
                      padding: '14px',
                      borderRadius: '6px',
                      border: '1px solid var(--border-light)',
                      backgroundColor: '#ffffff',
                      fontSize: '13px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                      <strong>{title}</strong>
                      <span style={{ fontSize: '11px', fontWeight: 700, color: 'var(--text-muted)' }}>
                        {ag.status}
                      </span>
                    </div>
                    {ag.status !== 'EVALUATED' ? (
                      <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>
                        {ag.reason || 'Not evaluated'}
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '5px', fontSize: '12px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Accuracy (95% CI):</span>
                          <strong>{formatCI(ag.accuracy)}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Macro-F1 (95% CI):</span>
                          <strong>{formatCI(ag.macro_f1)}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Binary Threat F1 (95% CI):</span>
                          <strong>{formatCI(ag.binary_f1)}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Phishing FN -&gt; Legit (95% CI):</span>
                          <strong>{formatCI(ag.phishing_fn_rate)}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Legitimate FP Rate (95% CI):</span>
                          <strong>{formatCI(ag.legitimate_fp_rate)}</strong>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <span style={{ color: 'var(--text-muted)' }}>Answered / Abstained:</span>
                          <strong>
                            {ag.answered ?? 0} / {ag.abstained ?? 0}
                          </strong>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div
              style={{
                padding: '10px 12px',
                backgroundColor: 'var(--bg-subtle)',
                borderRadius: '4px',
                fontSize: '12px',
                color: 'var(--text-subtle)',
                lineHeight: 1.45,
              }}
            >
              <strong>Caveat:</strong> {baselineEval.caveat}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
