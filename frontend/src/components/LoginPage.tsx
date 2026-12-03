import React, { useState } from 'react';
import { api, ApiError } from '../api/client';
import { Shield, Lock, AlertCircle, ArrowRight, Loader2 } from 'lucide-react';

interface LoginPageProps {
  onSuccess: () => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onSuccess }) => {
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim()) return;

    setLoading(true);
    setError(null);

    try {
      await api.login(password);
      onSuccess();
    } catch (err: any) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Login failed. Please check your credentials.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: 'var(--bg-app, #f8fafc)',
        padding: '20px',
      }}
    >
      <div
        className="card"
        style={{
          width: '100%',
          maxWidth: '420px',
          padding: '36px',
          borderRadius: '12px',
          boxShadow: '0 4px 20px rgba(0, 0, 0, 0.08)',
          backgroundColor: '#ffffff',
          border: '1px solid var(--border-light, #e2e8f0)',
        }}
      >
        <div style={{ textAlign: 'center', marginBottom: '28px' }}>
          <div
            style={{
              width: '54px',
              height: '54px',
              borderRadius: '12px',
              backgroundColor: '#eff6ff',
              color: 'var(--primary-navy, #1e3a8a)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              marginBottom: '16px',
            }}
          >
            <Shield style={{ width: '28px', height: '28px' }} />
          </div>
          <h1 style={{ fontSize: '20px', fontWeight: 600, color: 'var(--text-main, #0f172a)', margin: '0 0 6px' }}>
            Email Threat Platform
          </h1>
          <p style={{ fontSize: '13px', color: 'var(--text-muted, #64748b)', margin: 0 }}>
            Enter your access password to access SOC investigation tooling.
          </p>
        </div>

        {error && (
          <div
            role="alert"
            style={{
              padding: '12px 14px',
              borderRadius: '8px',
              backgroundColor: 'var(--threat-red-bg, #fef2f2)',
              border: '1px solid #fecaca',
              color: 'var(--threat-red, #b91c1c)',
              fontSize: '13px',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '10px',
              marginBottom: '20px',
            }}
          >
            <AlertCircle style={{ width: '18px', height: '18px', flexShrink: 0, marginTop: '1px' }} />
            <div>{error}</div>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div style={{ marginBottom: '20px' }}>
            <label
              htmlFor="access-password"
              style={{
                display: 'block',
                fontSize: '12px',
                fontWeight: 600,
                color: 'var(--text-muted, #475569)',
                marginBottom: '6px',
                textTransform: 'uppercase',
                letterSpacing: '0.04em',
              }}
            >
              Access Password
            </label>
            <div style={{ position: 'relative' }}>
              <input
                id="access-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter access password"
                required
                autoFocus
                disabled={loading}
                style={{
                  width: '100%',
                  padding: '10px 14px 10px 38px',
                  borderRadius: '6px',
                  border: '1px solid var(--border-light, #cbd5e1)',
                  fontSize: '14px',
                  outline: 'none',
                  boxSizing: 'border-box',
                }}
              />
              <Lock
                style={{
                  position: 'absolute',
                  left: '12px',
                  top: '11px',
                  width: '16px',
                  height: '16px',
                  color: '#94a3b8',
                }}
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading || !password.trim()}
            className="btn btn-primary"
            style={{
              width: '100%',
              padding: '11px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '8px',
              fontSize: '14px',
              fontWeight: 600,
            }}
          >
            {loading ? (
              <>
                <Loader2 className="spinner" style={{ width: '16px', height: '16px' }} />
                <span>Verifying...</span>
              </>
            ) : (
              <>
                <span>Sign In</span>
                <ArrowRight style={{ width: '16px', height: '16px' }} />
              </>
            )}
          </button>
        </form>

        <div style={{ marginTop: '24px', paddingTop: '18px', borderTop: '1px solid #f1f5f9', textAlign: 'center' }}>
          <span style={{ fontSize: '11px', color: '#94a3b8' }}>
            Protected by PBKDF2 constant-time authentication and rate limiting.
          </span>
        </div>
      </div>
    </div>
  );
};
