import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  KNOWN_EVIDENCE_CATEGORIES,
  ALL_EVIDENCE_CATEGORIES,
  EvidenceItemSchema,
  VerdictSchema,
  AvailabilityStatusSchema,
  CalibrationStatusSchema,
  EvidenceSeveritySchema,
  AgentReportSchema,
  getEvidenceCategoryLabel,
} from '../api/types';

describe('Evidence Category Contract & Tolerant Parsing', () => {
  let warnSpy: any;

  beforeEach(() => {
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    warnSpy.mockRestore();
  });

  it('contains all 14 backend evidence categories in KNOWN_EVIDENCE_CATEGORIES', () => {
    const expectedCategories = [
      'HEADER_MISMATCH',
      'AUTH_RESULTS',
      'RECEIVED_CHAIN',
      'ATTACHMENT_ANALYSIS',
      'URL_ANALYSIS',
      'PROMPT_INJECTION',
      'IP_REPUTATION',
      'CONTENT_ANOMALY',
      'BEC_IMPERSONATION',
      'PAYMENT_FRAUD',
      'FINANCIAL_RECORD',
      'LOOKALIKE_DOMAIN',
      'DOMAIN_INTELLIGENCE',
      'NETWORK_GEOLOCATION',
    ];

    expect(KNOWN_EVIDENCE_CATEGORIES.length).toBe(14);
    for (const cat of expectedCategories) {
      expect(KNOWN_EVIDENCE_CATEGORIES).toContain(cat);
    }
  });

  it('includes UNKNOWN_TYPE in ALL_EVIDENCE_CATEGORIES', () => {
    expect(ALL_EVIDENCE_CATEGORIES).toContain('UNKNOWN_TYPE');
    expect(ALL_EVIDENCE_CATEGORIES.length).toBe(15);
  });

  it('tolerantly parses unknown evidence types as UNKNOWN_TYPE and captures unrecognized_type', () => {
    const rawUnknownItem = {
      evidence_id: 'EV-099',
      category: 'SUPER_ADVANCED_HEURISTIC',
      description: 'An anomaly detected by a futuristic backend scanner.',
      source: 'Heuristics Scanner',
      parser_version: '1.0.0',
      provenance: 'Experimental test',
      severity: 'HIGH',
    };

    const parsed = EvidenceItemSchema.parse(rawUnknownItem);
    expect(parsed.category).toBe('UNKNOWN_TYPE');
    expect(parsed.unrecognized_type).toBe('SUPER_ADVANCED_HEURISTIC');
    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringContaining('SUPER_ADVANCED_HEURISTIC')
    );
  });

  it('preserves known categories without warning or unrecognized_type', () => {
    const rawKnownItem = {
      evidence_id: 'EV-100',
      category: 'NETWORK_GEOLOCATION',
      description: 'Public IP resolved to Ashburn, VA',
      source: 'GeoLite2 City',
      parser_version: '1.0.0',
      provenance: 'MaxMind GeoLite2 lookup',
      severity: 'INFO',
    };

    const parsed = EvidenceItemSchema.parse(rawKnownItem);
    expect(parsed.category).toBe('NETWORK_GEOLOCATION');
    expect(parsed.unrecognized_type).toBeUndefined();
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('strictly rejects invalid verdicts (security critical)', () => {
    expect(() => VerdictSchema.parse('SAFE')).toThrow();
    expect(() => VerdictSchema.parse('MALICIOUS')).toThrow();
    expect(() => VerdictSchema.parse('UNKNOWN')).toThrow();
    expect(VerdictSchema.parse('PHISHING')).toBe('PHISHING');
  });

  it('strictly rejects invalid availability status (security critical)', () => {
    expect(() => AvailabilityStatusSchema.parse('ONLINE')).toThrow();
    expect(() => AvailabilityStatusSchema.parse('OFFLINE')).toThrow();
    expect(AvailabilityStatusSchema.parse('AVAILABLE')).toBe('AVAILABLE');
  });

  it('strictly rejects invalid calibration status (security critical)', () => {
    expect(() => CalibrationStatusSchema.parse('VERIFIED')).toThrow();
    expect(() => CalibrationStatusSchema.parse('ACCURATE')).toThrow();
    expect(CalibrationStatusSchema.parse('UNVALIDATED')).toBe('UNVALIDATED');
  });

  it('strictly rejects invalid evidence severity (security critical)', () => {
    expect(() => EvidenceSeveritySchema.parse('FATAL')).toThrow();
    expect(() => EvidenceSeveritySchema.parse('WARN')).toThrow();
    expect(EvidenceSeveritySchema.parse('CRITICAL')).toBe('CRITICAL');
  });

  it('strictly rejects invalid round number in agent report (security critical)', () => {
    const invalidRoundReport = {
      agent_id: 'ml',
      round: 3, // Only 1 or 2 allowed
      protocol_version: '1.0.0',
      verdict: 'PHISHING',
      confidence: 0.9,
      calibration_status: 'DEMO_ONLY',
      findings: [],
      limitations: [],
      availability: 'AVAILABLE',
      created_at: new Date().toISOString(),
      model_identifiers: {},
    };

    expect(() => AgentReportSchema.parse(invalidRoundReport)).toThrow();
  });

  it('maps evidence categories to user-friendly labels correctly', () => {
    expect(getEvidenceCategoryLabel('NETWORK_GEOLOCATION')).toBe('Network Geolocation');
    expect(getEvidenceCategoryLabel('UNKNOWN_TYPE')).toBe('Other evidence');
    expect(getEvidenceCategoryLabel('RANDOM_UNRECOGNIZED_TYPE')).toBe('Other evidence');
    expect(getEvidenceCategoryLabel('PAYMENT_FRAUD')).toBe('Payment Fraud Pattern');
  });
});
