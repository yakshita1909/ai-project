import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { InvestigationDetailPage } from '../pages/InvestigationDetailPage';
import { api, ApiError } from '../api/client';
import { InvestigationStateSchema } from '../api/types';

vi.mock('../api/client', () => ({
  api: {
    getInvestigation: vi.fn(),
    getRelayTrace: vi.fn().mockResolvedValue(null),
    getRelatedInvestigations: vi.fn().mockResolvedValue([]),
    getDomainIntelStatus: vi.fn().mockResolvedValue(null),
    getExportUrl: vi.fn((id) => `/api/investigations/${id}/export`),
  },
  ApiError: class ApiError extends Error {
    constructor(message: string) {
      super(message);
      this.name = 'ApiError';
    }
  },
}));

vi.mock('../router', () => ({
  useRouter: () => ({
    params: { id: 'INV-TEST-EVIDENCE-01' },
    currentPath: '/investigations/INV-TEST-EVIDENCE-01',
    navigate: vi.fn(),
  }),
}));

describe('Evidence Display & Strict Verdict Error Handling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders unknown evidence type under "Other evidence" with visible unrecognized type note', async () => {
    const rawStateWithUnknownType = {
      investigation_id: 'INV-TEST-EVIDENCE-01',
      email_sha256: 'a1b2c3d4e5f6',
      receipt_time_utc: '2026-11-17T12:00:00Z',
      source: 'test_corpus',
      parser_version: '1.0.0',
      evidence: [
        {
          evidence_id: 'EV-001',
          category: 'FUTURE_QUANTUM_DETECTION',
          description: 'Quantum anomaly detected in message routing header.',
          source: 'Headers: X-Quantum-Hop',
          parser_version: '1.0.0',
          provenance: 'Future heuristic scanner',
          severity: 'HIGH',
        },
      ],
      reports: [],
      debate_messages: [],
      final_result: {
        final_verdict: 'SUSPICIOUS',
        confidence: 0.75,
        reasons: ['Quantum routing anomaly detected'],
        partial: false,
        matched_rule_id: 'R_SUSP_CUSTOM',
        agent_verdicts: {},
        prompt_injection_detected: false,
        risk_indicator: 60.0,
      },
    };

    // Parse through tolerant Zod schema
    const parsedState = InvestigationStateSchema.parse(rawStateWithUnknownType);
    expect(parsedState.evidence[0].category).toBe('UNKNOWN_TYPE');
    expect(parsedState.evidence[0].unrecognized_type).toBe('FUTURE_QUANTUM_DETECTION');

    vi.mocked(api.getInvestigation).mockResolvedValueOnce(parsedState);

    render(<InvestigationDetailPage />);

    // Page must load without crashing
    expect(await screen.findByText(/INV-TEST-EVIDENCE-01/i)).toBeInTheDocument();

    // "Other evidence" must appear in the UI
    const otherEvidenceBadges = await screen.findAllByText(/Other evidence/i);
    expect(otherEvidenceBadges.length).toBeGreaterThanOrEqual(1);

    // Visible plain-text note must be rendered in the document
    const note = await screen.findByText(/unrecognized type: FUTURE_QUANTUM_DETECTION/i);
    expect(note).toBeInTheDocument();
  });

  it('displays strict error state when response contains an invalid verdict', async () => {
    // When API client schema validation fails on invalid verdict, an ApiError is thrown
    const schemaError = new ApiError('Invalid option: expected one of PHISHING | SPAM | SUSPICIOUS | LEGITIMATE | NEEDS_REVIEW');
    vi.mocked(api.getInvestigation).mockRejectedValueOnce(schemaError);

    render(<InvestigationDetailPage />);

    // Error state header must be displayed
    expect(await screen.findByText(/Unable to Load Investigation/i)).toBeInTheDocument();
    // Error details must be visibly shown
    expect(await screen.findByText(/Invalid option: expected one of PHISHING/i)).toBeInTheDocument();
    // Standard content should not be displayed
    expect(screen.queryByText(/Forensic Agent Deliberation Reports/i)).not.toBeInTheDocument();
  });
});
