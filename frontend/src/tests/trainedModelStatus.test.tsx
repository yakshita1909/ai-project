import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { StatusPage } from '../pages/StatusPage';
import { api } from '../api/client';

vi.mock('../api/client', () => ({
  api: {
    getHealth: vi.fn(),
    getReadiness: vi.fn().mockResolvedValue(null),
    getBlocklistStatus: vi.fn().mockResolvedValue(null),
    getRetentionStatus: vi.fn().mockResolvedValue(null),
    getAlertsStatus: vi.fn().mockResolvedValue(null),
    getGeoIPStatus: vi.fn().mockResolvedValue(null),
    getBaselineEvaluation: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}));

describe('Trained Model Labeling on System Status Page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('displays Fine-tuned from convaiinnovations/laya-typed-decisions label when active', async () => {
    vi.mocked(api.getHealth).mockResolvedValueOnce({
      status: 'ok',
      agents: [
        {
          agent_id: 'laya',
          name: 'Fine-tuned from convaiinnovations/laya-typed-decisions (run LAYA-TEST-01)',
          availability: 'AVAILABLE',
          availability_reason: null,
          calibration_status: 'UNVALIDATED',
          details: { is_fine_tuned: true, trained_run_id: 'LAYA-TEST-01' },
        },
      ],
      system_info: {
        platform: 'Email Threat Detection Platform',
        version: '1.0.0',
        runtime: 'FastAPI',
        timestamp_utc: '2026-11-17T18:00:00Z',
        auth_enabled: false,
      },
    });
    vi.mocked(api.getBaselineEvaluation).mockResolvedValueOnce({
      evaluated: false,
      latest_run: null,
      caveat: 'Not evaluated.',
    });

    render(<StatusPage />);

    expect(
      await screen.findByText(/Fine-tuned from convaiinnovations\/laya-typed-decisions \(run LAYA-TEST-01\)/i)
    ).toBeInTheDocument();
  });

  it('displays Agent 2 Gemini as Enabled & Online with model name when AVAILABLE', async () => {
    vi.mocked(api.getHealth).mockResolvedValueOnce({
      status: 'ok',
      agents: [
        {
          agent_id: 'gemini',
          name: 'Agent 2: Gemini Cloud LLM (Privacy-Gated Reasoning)',
          availability: 'AVAILABLE',
          availability_reason: null,
          calibration_status: 'UNVALIDATED',
          details: { redaction: true, api_model: 'gemini-3.5-flash-lite' },
        },
      ],
      system_info: {
        platform: 'Email Threat Detection Platform',
        version: '1.0.0',
        runtime: 'FastAPI',
        timestamp_utc: '2026-11-18T10:45:00Z',
        auth_enabled: false,
      },
    });
    vi.mocked(api.getReadiness).mockResolvedValueOnce({
      ready: true,
      agents: { gemini: { ready: true, enabled: true } },
    });
    vi.mocked(api.getBaselineEvaluation).mockResolvedValueOnce({
      evaluated: false,
      latest_run: null,
      caveat: 'Not evaluated.',
    });

    render(<StatusPage />);

    expect(await screen.findByText(/Structured Reasoning \(gemini-3\.5-flash-lite\)/i)).toBeInTheDocument();
    expect(await screen.findByText(/Enabled & Online/i)).toBeInTheDocument();
    expect(await screen.findByText(/Active \(ENABLE_GEMINI=true\)/i)).toBeInTheDocument();
  });

  it('displays Agent 2 Gemini as Privacy Gate / Key Unset when UNAVAILABLE', async () => {
    vi.mocked(api.getHealth).mockResolvedValueOnce({
      status: 'ok',
      agents: [
        {
          agent_id: 'gemini',
          name: 'Agent 2: Gemini Cloud LLM (Privacy-Gated Reasoning)',
          availability: 'UNAVAILABLE',
          availability_reason: 'Gemini disabled by default',
          calibration_status: 'UNVALIDATED',
          details: { redaction: true, api_model: 'gemini-3.5-flash-lite' },
        },
      ],
      system_info: {
        platform: 'Email Threat Detection Platform',
        version: '1.0.0',
        runtime: 'FastAPI',
        timestamp_utc: '2026-11-18T10:45:00Z',
        auth_enabled: false,
      },
    });
    vi.mocked(api.getReadiness).mockResolvedValueOnce({
      ready: true,
      agents: { gemini: { ready: false, enabled: false } },
    });
    vi.mocked(api.getBaselineEvaluation).mockResolvedValueOnce({
      evaluated: false,
      latest_run: null,
      caveat: 'Not evaluated.',
    });

    render(<StatusPage />);

    expect(await screen.findByText(/Privacy Gate \/ Key Unset/i)).toBeInTheDocument();
    expect(await screen.findByText(/^Disabled by Default$/i)).toBeInTheDocument();
  });
});
