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

const mockHealth = {
  status: 'ok',
  agents: [],
  system_info: {
    platform: 'Email Threat Detection Platform',
    version: '1.0.0',
    runtime: 'FastAPI',
    timestamp_utc: '2026-11-17T12:00:00Z',
    auth_enabled: false,
  },
};

describe('System Status Baseline Evaluation Panel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getHealth).mockResolvedValue(mockHealth);
  });

  it('shows "Not evaluated" and no fabricated metrics when no stored run exists', async () => {
    vi.mocked(api.getBaselineEvaluation).mockResolvedValueOnce({
      evaluated: false,
      latest_run: null,
      caveat: 'Not evaluated. No stored offline baseline evaluation run was found.',
    });

    render(<StatusPage />);

    const panel = await screen.findByTestId('baseline-evaluation-panel');
    expect(panel).toHaveTextContent(/Baseline evaluation/i);
    expect(panel).toHaveTextContent(/Not evaluated/i);
    expect(panel).not.toHaveTextContent(/Accuracy \(95% CI\)/i);
  });

  it('renders stored run metrics with 95% CIs, limited warning, and caveat', async () => {
    vi.mocked(api.getBaselineEvaluation).mockResolvedValueOnce({
      evaluated: true,
      latest_run: {
        run_id: 'EVAL-20261117T120000Z-ABC123',
        created_at_utc: '2026-11-17T12:00:00+00:00',
        test_count: 80,
        split_hash: 'deadbeef1234',
        datasets: [{ name: 'ds1', source_name: 'SynthSource', kept_rows: 400, year: 2025, synthetic: true }],
        limited: true,
        limited_reasons: ['Small test set: 80 evaluated examples is below configured threshold (200).'],
        label_mismatches_count: 0,
        agents: {
          ml: {
            status: 'EVALUATED',
            calibration_status: 'DEMO_ONLY',
            total_examples: 80,
            answered: 80,
            abstained: 0,
            accuracy: { point: 0.75, ci_low: 0.65, ci_high: 0.85 },
            macro_f1: { point: 0.72, ci_low: 0.61, ci_high: 0.83 },
            binary_f1: { point: 0.78, ci_low: 0.68, ci_high: 0.88 },
            phishing_fn_rate: { point: 0.15, ci_low: 0.05, ci_high: 0.28 },
            legitimate_fp_rate: { point: 0.10, ci_low: 0.02, ci_high: 0.20 },
          },
          laya: {
            status: 'UNAVAILABLE',
            reason: 'Local Laya weights unavailable',
            calibration_status: 'UNVALIDATED',
          },
        },
      },
      caveat: 'Offline held-out evaluation; confidence scores remain uncalibrated.',
    });

    render(<StatusPage />);

    const panel = await screen.findByTestId('baseline-evaluation-panel');
    expect(panel).toHaveTextContent(/EVALUATED \(LIMITED\)/i);
    expect(panel).toHaveTextContent(/EVAL-20261117T120000Z-ABC123/i);
    expect(panel).toHaveTextContent(/SynthSource \(400\)/i);
    expect(panel).toHaveTextContent(/75\.0% \[65\.0%, 85\.0%\]/i);
    expect(panel).toHaveTextContent(/Local Laya weights unavailable/i);
    expect(panel).toHaveTextContent(/Small test set/i);
    expect(panel).toHaveTextContent(/confidence scores remain uncalibrated/i);
  });
});
