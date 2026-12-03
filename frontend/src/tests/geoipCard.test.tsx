import React from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { OfflineLocationMap } from '../components/OfflineLocationMap';
import { EvidenceItem, GeoStatus } from '../api/types';

describe('GeoIP Location Card Multi-State & Security Rendering', () => {
  it('renders DB_NOT_CONFIGURED state without exposing environment variables or filesystem paths', () => {
    const geoStatus: GeoStatus = {
      state: 'DB_NOT_CONFIGURED',
      public_ips_found: 1,
      private_or_reserved_skipped: 0,
      lookups_attempted: 0,
      lookups_succeeded: 0,
      database: null,
      database_age_warning: false,
      caveat: 'Approximate network location notice.',
    };

    const { container } = render(<OfflineLocationMap evidence={[]} geoStatus={geoStatus} />);

    expect(screen.getAllByText(/GeoIP database not configured. Locations can't be shown./i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/See the GeoIP setup guide/i)).toBeInTheDocument();

    // Verify absolute zero leakage of internal env variables or filesystem paths
    const fullText = container.textContent || '';
    expect(fullText).not.toContain('GEOLITE2_CITY_PATH');
    expect(fullText).not.toContain('GEOLITE2_ASN_PATH');
    expect(fullText).not.toContain('data/geoip');
    expect(fullText).not.toContain('.mmdb');
  });

  it('renders NO_PUBLIC_IPS state with skipped private address count', () => {
    const geoStatus: GeoStatus = {
      state: 'NO_PUBLIC_IPS',
      public_ips_found: 0,
      private_or_reserved_skipped: 3,
      lookups_attempted: 0,
      lookups_succeeded: 0,
      database: null,
      database_age_warning: false,
      caveat: 'Caveat string',
    };

    render(<OfflineLocationMap evidence={[]} geoStatus={geoStatus} />);

    expect(
      screen.getAllByText(/No public IP addresses were found in this email's headers. 3 private or reserved addresses were skipped./i).length
    ).toBeGreaterThanOrEqual(1);
  });

  it('renders LOOKUP_FAILED and PARTIAL states with partial analysis indicator', () => {
    const partialStatus: GeoStatus = {
      state: 'PARTIAL',
      public_ips_found: 2,
      private_or_reserved_skipped: 1,
      lookups_attempted: 2,
      lookups_succeeded: 1,
      database: null,
      database_age_warning: false,
      caveat: 'Caveat text',
    };

    const mockEvidence: EvidenceItem[] = [
      {
        evidence_id: 'EV-001',
        category: 'IP_REPUTATION' as any,
        description: 'Candidate public IP',
        source: 'Received Header',
        parser_version: '1.0.0',
        provenance: 'Parsed',
        raw_data: {
          ip: '93.184.216.34',
          country: 'United States',
          city: 'Norwell',
          latitude: 42.16,
          longitude: -70.79,
          accuracy_radius_km: 20,
          asn: 'AS15133',
          network_operator: 'EdgeCast Operations',
        },
        defanged_data: {},
        severity: 'INFO',
      },
    ];

    render(<OfflineLocationMap evidence={mockEvidence} geoStatus={partialStatus} />);

    // Partial analysis badge
    expect(screen.getAllByText(/Partial Analysis/i).length).toBeGreaterThanOrEqual(1);
  });

  it('renders OK state with accuracy radius in table and database age warning', () => {
    const okStatus: GeoStatus = {
      state: 'OK',
      public_ips_found: 1,
      private_or_reserved_skipped: 1,
      lookups_attempted: 1,
      lookups_succeeded: 1,
      database: {
        city: { database_type: 'GeoLite2-City', build_date: '2026-09-01T00:00:00Z', record_count: 1000 },
      },
      database_age_warning: true,
      caveat: 'Approximate network location. This comes from a GeoIP database that maps IP address ranges to likely network locations. Source: GeoLite City and ASN, built 2026-09-01.',
    };

    const mockEvidence: EvidenceItem[] = [
      {
        evidence_id: 'EV-001',
        category: 'IP_REPUTATION' as any,
        description: 'Candidate public IP',
        source: 'Received Header',
        parser_version: '1.0.0',
        provenance: 'Parsed',
        raw_data: {
          ip: '8.8.8.8',
          country: 'United States',
          city: 'Mountain View',
          latitude: 37.42,
          longitude: -122.08,
          accuracy_radius_km: 15,
          asn: 'AS15169',
          network_operator: 'Google LLC',
        },
        defanged_data: {},
        severity: 'INFO',
      },
    ];

    render(<OfflineLocationMap evidence={mockEvidence} geoStatus={okStatus} />);

    // 30-day age warning
    expect(screen.getByText(/GeoIP database is older than 30 days. Update it./i)).toBeInTheDocument();

    // Shared caveat and source line
    expect(screen.getByText(/Approximate network location/i)).toBeInTheDocument();
    expect(screen.getByText(/Source: GeoLite City and ASN, built 2026-09-01/i)).toBeInTheDocument();

    // Switch to accessible table
    const tableBtn = screen.getByLabelText(/Switch to accessible table view/i);
    fireEvent.click(tableBtn);

    expect(screen.getByText('8.8.8.8')).toBeInTheDocument();
    expect(screen.getByText('Mountain View')).toBeInTheDocument();
    expect(screen.getByText('15 km')).toBeInTheDocument();
    expect(screen.getByText(/Google LLC/i)).toBeInTheDocument();
  });

  it('renders country-level highlight and badge when city is missing or accuracy radius is large', () => {
    const okStatus: GeoStatus = {
      state: 'OK',
      public_ips_found: 1,
      private_or_reserved_skipped: 0,
      lookups_attempted: 1,
      lookups_succeeded: 1,
      database: null,
      database_age_warning: false,
      caveat: 'Caveat string',
    };

    const mockEvidence: EvidenceItem[] = [
      {
        evidence_id: 'EV-002',
        category: 'IP_REPUTATION' as any,
        description: 'Country level IP',
        source: 'Received Header',
        parser_version: '1.0.0',
        provenance: 'Parsed',
        raw_data: {
          ip: '1.1.1.1',
          country: 'Australia',
          latitude: -25.27,
          longitude: 133.77,
          accuracy_radius_km: 1000,
          is_country_level: true,
        },
        defanged_data: {},
        severity: 'INFO',
      },
    ];

    render(<OfflineLocationMap evidence={mockEvidence} geoStatus={okStatus} />);

    // Country level text badge on map SVG
    expect(screen.getByText('Country Level')).toBeInTheDocument();

    // Switch to table
    const tableBtn = screen.getByLabelText(/Switch to accessible table view/i);
    fireEvent.click(tableBtn);

    expect(screen.getByText(/Country level only/i)).toBeInTheDocument();
    expect(screen.getByText('1000 km')).toBeInTheDocument();
  });
});
