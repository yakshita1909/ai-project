import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { InvestigationDetailPage } from '../pages/InvestigationDetailPage';
import { OfflineLocationMap } from '../components/OfflineLocationMap';
import { api } from '../api/client';
import { InvestigationState, EvidenceItem } from '../api/types';

vi.mock('../api/client', () => ({
  api: {
    getInvestigation: vi.fn(),
    getRelayTrace: vi.fn(),
    getRelatedInvestigations: vi.fn(),
    getDomainIntelStatus: vi.fn(),
    getExportUrl: vi.fn((id) => `/api/investigations/${id}/export`),
  },
  ApiError: class extends Error {},
}));

vi.mock('../router', () => ({
  useRouter: () => ({
    params: { id: 'inv-test-phase' },
    currentPath: '/investigations/inv-test-phase',
    navigate: vi.fn(),
  }),
}));

describe('Phase B & E Frontend Validations', () => {
  beforeEach(() => {
    vi.mocked(api.getRelayTrace).mockResolvedValue({
      total_hops: 0,
      hops: [],
      anomalies_detected: [],
      forgery_caveat: 'Caveat',
    });
    vi.mocked(api.getRelatedInvestigations).mockResolvedValue([]);
    vi.mocked(api.getDomainIntelStatus).mockResolvedValue({
      enabled: false,
      disclosure_notice: '',
      policy: '',
      allowed_protocols: [],
      forbidden_protocols: [],
      bounds: {},
    });
  });

  it('renders bank details as masked with explicit fraud disclaimer', async () => {
    const mockState: InvestigationState = {
      investigation_id: 'inv-test-phase',
      email_sha256: 'sha256banktest',
      source: 'test',
      parser_version: '1.0.0',
      from_address: 'finance@victim-corp.com',
      from_masked: 'f*****e@victim-corp.com',
      evidence: [
        {
          evidence_id: 'EV-BANK-001',
          category: 'FINANCIAL_RECORD',
          description: 'IBAN present: GB29****3210 (masked)',
          source: 'PaymentScanner',
          parser_version: '1.0.0',
          provenance: 'Body scan',
          raw_data: { masked_iban: 'GB29****3210' },
          defanged_data: {},
          severity: 'INFO',
        },
      ],
      reports: [],
      debate_messages: [],
      final_result: {
        final_verdict: 'SUSPICIOUS',
        confidence: 0.85,
        reasons: [],
        partial: false,
        risk_indicator: 55.0,
        prompt_injection_detected: false,
      },
    };

    vi.mocked(api.getInvestigation).mockResolvedValueOnce(mockState);

    render(<InvestigationDetailPage />);

    // Bank details header
    const bankHeader = await screen.findByRole('heading', { name: /Bank Details Present in Email/i });
    expect(bankHeader).toBeInTheDocument();

    // Fraud caveat disclaimer
    expect(screen.getByText(/Bank details present in email, never proof of fraud alone/i)).toBeInTheDocument();

    // Masked value appears in UI
    expect(screen.getAllByText(/IBAN present: GB29\*\*\*\*3210 \(masked\)/i).length).toBeGreaterThanOrEqual(1);
  });

  it('masks sender address by default and toggles unmasked view on button click', async () => {
    const mockState: InvestigationState = {
      investigation_id: 'inv-test-sender',
      email_sha256: 'sha256sendertest',
      source: 'test',
      parser_version: '1.0.0',
      from_address: 'ceo.victim@corporate.com',
      from_masked: 'c********m@corporate.com',
      evidence: [],
      reports: [],
      debate_messages: [],
      final_result: null,
    };

    vi.mocked(api.getInvestigation).mockResolvedValueOnce(mockState);

    render(<InvestigationDetailPage />);

    // By default, masked sender is displayed
    const maskedSender = await screen.findByText('c********m@corporate.com');
    expect(maskedSender).toBeInTheDocument();
    expect(screen.queryByText('ceo.victim@corporate.com')).toBeNull();

    // Click Reveal toggle
    const revealBtn = screen.getByTitle(/Reveal full sender address/i);
    fireEvent.click(revealBtn);

    // Full unmasked sender is now visible
    expect(screen.getByText('ceo.victim@corporate.com')).toBeInTheDocument();
  });

  it('renders offline location map with approximate location caveat and accessible table fallback', () => {
    const mockEvidence: EvidenceItem[] = [
      {
        evidence_id: 'EV-GEO-1',
        category: 'IP_REPUTATION',
        description: 'Public hop IP located',
        source: 'RelayHopParser',
        parser_version: '1.0.0',
        provenance: 'Received header',
        raw_data: {
          public_ip: '198.51.100.25',
          country: 'Germany',
          city: 'Frankfurt',
          latitude: 50.11,
          longitude: 8.68,
        },
        defanged_data: {},
        severity: 'INFO',
      },
    ];

    render(<OfflineLocationMap evidence={mockEvidence} />);

    // Geolocation caveat
    expect(screen.getByText(/Approximate network location/i)).toBeInTheDocument();
    expect(screen.getByText(/Private and reserved addresses are not looked up/i)).toBeInTheDocument();

    // Accessible table toggle button
    const tableBtn = screen.getByLabelText(/Switch to accessible table view/i);
    expect(tableBtn).toBeInTheDocument();

    fireEvent.click(tableBtn);
    expect(screen.getByText('Frankfurt')).toBeInTheDocument();
    expect(screen.getByText('Germany')).toBeInTheDocument();
  });
});
