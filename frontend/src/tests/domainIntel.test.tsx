import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { InvestigationDetailPage } from '../pages/InvestigationDetailPage';
import { api, ApiError } from '../api/client';
import { InvestigationStateSchema } from '../api/types';

vi.mock('../api/client', () => {
  class MockApiError extends Error {
    public status?: number;
    public details?: any;
    public requestId?: string;
    public errorCode?: string;

    constructor(message: string, status?: number, details?: any, requestId?: string, errorCode?: string) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.details = details;
      this.requestId = requestId;
      this.errorCode = errorCode;
    }
  }

  return {
    api: {
      getInvestigation: vi.fn(),
      getRelayTrace: vi.fn().mockResolvedValue(null),
      getRelatedInvestigations: vi.fn().mockResolvedValue([]),
      getDomainIntelStatus: vi.fn(),
      enrichDomains: vi.fn(),
      getExportUrl: vi.fn((id) => `/api/investigations/${id}/export`),
    },
    ApiError: MockApiError,
  };
});

vi.mock('../router', () => ({
  useRouter: () => ({
    params: { id: 'INV-DOM-UI-01' },
    currentPath: '/investigations/INV-DOM-UI-01',
    navigate: vi.fn(),
  }),
}));

const baseState = InvestigationStateSchema.parse({
  investigation_id: 'INV-DOM-UI-01',
  email_sha256: 'a'.repeat(64),
  receipt_time_utc: '2026-11-17T12:00:00Z',
  source: 'test_corpus',
  parser_version: '1.0.0',
  evidence: [],
  reports: [],
  debate_messages: [],
  final_result: {
    final_verdict: 'NEEDS_REVIEW',
    confidence: 0.5,
    reasons: ['Insufficient evidence'],
    partial: true,
    matched_rule_id: 'R_REVIEW',
    agent_verdicts: {},
    prompt_injection_detected: false,
    risk_indicator: 40.0,
  },
});

const enabledDomainStatus = {
  enabled: true,
  disclosure_notice: 'Active DNS queries reach authoritative nameservers.',
  policy: 'Domain intelligence is ENABLED for manual analyst-confirmed enrichment.',
  allowed_protocols: ['DNS (A, AAAA, MX, TXT)', 'RDAP'],
  forbidden_protocols: ['HTTP/HTTPS'],
  bounds: { max_domains_per_run: 5, timeout_seconds: 5.0 },
};

describe('Domain Intelligence Enrichment UI & Failure Handling', () => {
  let alertSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.clearAllMocks();
    alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {});
  });

  it('never uses alert(), resets button, closes modal, and renders inline error with Request ID and Retry on API failure', async () => {
    vi.mocked(api.getInvestigation).mockResolvedValue(baseState);
    vi.mocked(api.getDomainIntelStatus).mockResolvedValue(enabledDomainStatus);
    vi.mocked(api.enrichDomains).mockRejectedValueOnce(
      new ApiError(
        'Domain enrichment encountered an internal server error.',
        500,
        undefined,
        'REQ-ERR50099',
        'DOMAIN_ENRICHMENT_ERROR'
      )
    );

    render(<InvestigationDetailPage />);

    const openBtn = await screen.findByRole('button', { name: /Enrich Domain Intelligence/i });
    fireEvent.click(openBtn);

    const confirmBtn = await screen.findByRole('button', { name: /I Agree & Run Lookups/i });
    fireEvent.click(confirmBtn);

    // Inline feedback banner must appear with role="status" and aria-live="polite"
    const feedback = await screen.findByTestId('domain-intel-feedback');
    expect(feedback).toHaveAttribute('role', 'status');
    expect(feedback).toHaveAttribute('aria-live', 'polite');
    expect(feedback).toHaveTextContent(/Domain Enrichment Failed/i);
    expect(feedback).toHaveTextContent(/Request ID: REQ-ERR50099/i);

    // Browser alert must NEVER be called
    expect(alertSpy).not.toHaveBeenCalled();

    // Disclosure modal must be closed
    expect(screen.queryByText(/Confirm External Domain Intelligence Queries/i)).not.toBeInTheDocument();

    // Button must reset from "Enriching..." back to enabled "Enrich Domain Intelligence"
    const resetBtn = screen.getByRole('button', { name: /Enrich Domain Intelligence/i });
    expect(resetBtn).not.toBeDisabled();

    // Retry button must be visible
    const retryBtn = screen.getByRole('button', { name: /Retry/i });
    expect(retryBtn).toBeInTheDocument();
  });

  it('renders structured RESOLVER_UNAVAILABLE failure reason, Request ID, and resets button', async () => {
    vi.mocked(api.getInvestigation).mockResolvedValue(baseState);
    vi.mocked(api.getDomainIntelStatus).mockResolvedValue(enabledDomainStatus);
    vi.mocked(api.enrichDomains).mockResolvedValueOnce({
      status: 'FAILED',
      state: 'FAILED',
      request_id: 'REQ-LIBMISS1',
      investigation_id: 'INV-DOM-UI-01',
      enriched_evidence_count: 0,
      results: [
        {
          domain: 'example.com',
          status: 'RESOLVER_UNAVAILABLE',
          reason: 'DNS library missing: see docs/DOMAIN_INTEL.md',
          queried_at_utc: '2026-11-17T12:05:00Z',
          dns: {},
          rdap: {},
        },
      ],
      new_evidence: [],
    });

    render(<InvestigationDetailPage />);

    fireEvent.click(await screen.findByRole('button', { name: /Enrich Domain Intelligence/i }));
    fireEvent.click(await screen.findByRole('button', { name: /I Agree & Run Lookups/i }));

    const feedback = await screen.findByTestId('domain-intel-feedback');
    expect(feedback).toHaveTextContent(/DNS library missing: see docs\/DOMAIN_INTEL\.md/i);
    expect(feedback).toHaveTextContent(/RESOLVER_UNAVAILABLE/i);
    expect(feedback).toHaveTextContent(/Request ID: REQ-LIBMISS1/i);
    expect(screen.getByRole('button', { name: /Retry/i })).toBeInTheDocument();
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it('displays NXDOMAIN as a valid enrichment result (not a failure)', async () => {
    vi.mocked(api.getInvestigation).mockResolvedValue(baseState);
    vi.mocked(api.getDomainIntelStatus).mockResolvedValue(enabledDomainStatus);
    vi.mocked(api.enrichDomains).mockResolvedValueOnce({
      status: 'DONE',
      state: 'DONE',
      request_id: 'REQ-NXD00001',
      investigation_id: 'INV-DOM-UI-01',
      enriched_evidence_count: 1,
      results: [
        {
          domain: 'nonexistent.example.com',
          status: 'NXDOMAIN',
          reason: 'Domain does not exist in authoritative DNS (NXDOMAIN)',
          queried_at_utc: '2026-11-17T12:06:00Z',
          dns: {},
          rdap: {},
        },
      ],
      new_evidence: [],
    });

    render(<InvestigationDetailPage />);

    fireEvent.click(await screen.findByRole('button', { name: /Enrich Domain Intelligence/i }));
    fireEvent.click(await screen.findByRole('button', { name: /I Agree & Run Lookups/i }));

    const feedback = await screen.findByTestId('domain-intel-feedback');
    expect(feedback).toHaveTextContent(/Domain Enrichment Completed/i);
    expect(feedback).toHaveTextContent(/NXDOMAIN/i);
    expect(feedback).toHaveTextContent(/nonexistent\[\.\]example\[\.\]com/i);
    expect(feedback).not.toHaveTextContent(/Domain Enrichment Failed/i);
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it('does not expose environment variable names when feature is disabled', async () => {
    vi.mocked(api.getInvestigation).mockResolvedValue(baseState);
    vi.mocked(api.getDomainIntelStatus).mockResolvedValue({
      enabled: false,
      disclosure_notice: 'Active DNS queries reach authoritative nameservers.',
      policy: 'Domain intelligence is DISABLED by default.',
      allowed_protocols: [],
      forbidden_protocols: [],
      bounds: {},
    });

    render(<InvestigationDetailPage />);

    expect(await screen.findByText(/Domain Intelligence is OFF by default/i)).toBeInTheDocument();
    expect(screen.queryByText(/ENABLE_DOMAIN_INTEL/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Enrich Domain Intelligence/i })).not.toBeInTheDocument();
  });
});
