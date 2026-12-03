import React, { useEffect, useState } from 'react';
import { api } from '../api/client';
import { AlertItem } from '../api/types';
import { useRouter } from '../router';
import {
  Bell,
  X,
  Check,
  AlertTriangle,
  ShieldAlert,
  Info,
  ExternalLink,
  Loader2,
} from 'lucide-react';

interface AlertCenterModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAlertAcknowledged?: () => void;
}

export const AlertCenterModal: React.FC<AlertCenterModalProps> = ({
  isOpen,
  onClose,
  onAlertAcknowledged,
}) => {
  const { navigate } = useRouter();
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [showAcknowledged, setShowAcknowledged] = useState(false);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const data = await api.listAlerts(showAcknowledged ? undefined : false);
      setAlerts(data);
    } catch (err) {
      console.error('Failed to fetch alerts:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      fetchAlerts();
    }
  }, [isOpen, showAcknowledged]);

  const handleAcknowledge = async (alertId: string) => {
    try {
      await api.acknowledgeAlert(alertId);
      setAlerts((prev) =>
        prev.map((a) => (a.alert_id === alertId ? { ...a, acknowledged: true } : a))
      );
      if (onAlertAcknowledged) onAlertAcknowledged();
    } catch (err) {
      console.error('Failed to acknowledge alert:', err);
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-labelledby="alert-center-title"
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'rgba(15, 23, 42, 0.65)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 9999,
        padding: '20px',
      }}
    >
      <div
        className="card"
        style={{
          width: '100%',
          maxWidth: '680px',
          maxHeight: '85vh',
          backgroundColor: '#ffffff',
          borderRadius: '12px',
          display: 'flex',
          flexDirection: 'column',
          boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.2)',
          overflow: 'hidden',
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-light, #e2e8f0)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            backgroundColor: '#f8fafc',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                backgroundColor: 'var(--threat-red-bg, #fef2f2)',
                color: 'var(--threat-red, #dc2626)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <Bell style={{ width: '18px', height: '18px' }} />
            </div>
            <div>
              <h2 id="alert-center-title" style={{ fontSize: '16px', fontWeight: 600, margin: 0 }}>
                In-App Alert Center
              </h2>
              <span style={{ fontSize: '12px', color: '#64748b' }}>
                Persistent threat and adversary alerts (persisted in SQLite)
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={showAcknowledged}
                onChange={(e) => setShowAcknowledged(e.target.checked)}
              />
              Show Acknowledged
            </label>

            <button
              onClick={onClose}
              className="btn btn-secondary"
              aria-label="Close Alert Center"
              style={{ padding: '6px', border: 'none', background: 'transparent' }}
            >
              <X style={{ width: '18px', height: '18px' }} />
            </button>
          </div>
        </div>

        {/* Content */}
        <div style={{ padding: '16px 20px', overflowY: 'auto', flex: 1 }}>
          {loading ? (
            <div style={{ padding: '40px', textAlign: 'center', color: '#64748b' }}>
              <Loader2 className="spinner" style={{ width: '24px', height: '24px', margin: '0 auto 10px' }} />
              <p style={{ margin: 0, fontSize: '13px' }}>Loading persistent alerts...</p>
            </div>
          ) : alerts.length === 0 ? (
            <div style={{ padding: '40px', textAlign: 'center', color: '#64748b' }}>
              <Check style={{ width: '32px', height: '32px', color: 'var(--clean-green, #16a34a)', margin: '0 auto 10px' }} />
              <p style={{ fontWeight: 600, margin: '0 0 4px', fontSize: '14px' }}>No active threat alerts</p>
              <p style={{ fontSize: '12px', margin: 0 }}>All past alerts have been triaged and acknowledged.</p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {alerts.map((alt) => {
                const isCrit = alt.severity === 'CRITICAL';
                return (
                  <div
                    key={alt.alert_id}
                    style={{
                      padding: '14px 16px',
                      borderRadius: '8px',
                      border: `1px solid ${isCrit ? '#fecaca' : '#fed7aa'}`,
                      backgroundColor: isCrit ? '#fef2f2' : '#fffaf0',
                      opacity: alt.acknowledged ? 0.65 : 1,
                      display: 'flex',
                      alignItems: 'flex-start',
                      justifyContent: 'space-between',
                      gap: '12px',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
                      {isCrit ? (
                        <ShieldAlert style={{ width: '18px', height: '18px', color: 'var(--threat-red)', flexShrink: 0, marginTop: '2px' }} />
                      ) : (
                        <AlertTriangle style={{ width: '18px', height: '18px', color: 'var(--warning-amber)', flexShrink: 0, marginTop: '2px' }} />
                      )}
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '2px' }}>
                          <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-main)' }}>
                            {alt.title}
                          </span>
                          <span
                            className={`badge ${isCrit ? 'badge-danger' : 'badge-warning'}`}
                            style={{ fontSize: '10px', padding: '1px 6px' }}
                          >
                            {alt.severity}
                          </span>
                        </div>
                        <p style={{ fontSize: '12px', color: '#475569', margin: '0 0 6px' }}>
                          {alt.description}
                        </p>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', fontSize: '11px', color: '#64748b' }}>
                          <span>Time: {new Date(alt.created_at_utc).toLocaleString()}</span>
                          <button
                            onClick={() => {
                              onClose();
                              navigate(`/investigations/${alt.investigation_id}`);
                            }}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: 'var(--primary-navy)',
                              fontWeight: 600,
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '3px',
                              padding: 0,
                            }}
                          >
                            View Investigation <ExternalLink style={{ width: '10px', height: '10px' }} />
                          </button>
                        </div>
                      </div>
                    </div>

                    {!alt.acknowledged && (
                      <button
                        onClick={() => handleAcknowledge(alt.alert_id)}
                        className="btn btn-secondary"
                        style={{ fontSize: '11px', padding: '4px 10px', flexShrink: 0 }}
                      >
                        Acknowledge
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer */}
        <div
          style={{
            padding: '12px 20px',
            borderTop: '1px solid #f1f5f9',
            backgroundColor: '#f8fafc',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '11px',
            color: '#64748b',
          }}
        >
          <span>Webhook dispatch active: NEVER sends email content or sender addresses.</span>
          <button onClick={onClose} className="btn btn-secondary" style={{ padding: '5px 12px', fontSize: '12px' }}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
