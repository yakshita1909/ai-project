import { z } from 'zod';

// =====================================================================
// 1. Zod Schemas for Runtime Validation
// =====================================================================

export const VerdictSchema = z.enum([
  'PHISHING',
  'SPAM',
  'SUSPICIOUS',
  'LEGITIMATE',
  'ABSTAIN',
]);

export const ConsensusVerdictSchema = z.enum([
  'PHISHING',
  'SPAM',
  'SUSPICIOUS',
  'LEGITIMATE',
  'NEEDS_REVIEW',
]);

export const CalibrationStatusSchema = z.enum([
  'UNVALIDATED',
  'DEMO_ONLY',
  'VALIDATED',
]);

export const AvailabilityStatusSchema = z.enum([
  'AVAILABLE',
  'DEGRADED',
  'UNAVAILABLE',
]);

export const AgentIdSchema = z.enum(['ml', 'gemini', 'laya']);

export const KNOWN_EVIDENCE_CATEGORIES = [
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
] as const;

export type KnownEvidenceCategory = typeof KNOWN_EVIDENCE_CATEGORIES[number];

export const ALL_EVIDENCE_CATEGORIES = [
  ...KNOWN_EVIDENCE_CATEGORIES,
  'UNKNOWN_TYPE',
] as const;

export type EvidenceCategory = typeof ALL_EVIDENCE_CATEGORIES[number];

export const EvidenceCategorySchema = z.enum(ALL_EVIDENCE_CATEGORIES);

export const EvidenceSeveritySchema = z.enum([
  'INFO',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

export const EVIDENCE_CATEGORY_LABELS: Record<EvidenceCategory, string> = {
  HEADER_MISMATCH: 'Header Mismatch',
  AUTH_RESULTS: 'Authentication Results',
  RECEIVED_CHAIN: 'Received Hops Chain',
  ATTACHMENT_ANALYSIS: 'Attachment Analysis',
  URL_ANALYSIS: 'URL Analysis',
  PROMPT_INJECTION: 'Prompt Injection Defense',
  IP_REPUTATION: 'IP Reputation',
  CONTENT_ANOMALY: 'Content Anomaly',
  BEC_IMPERSONATION: 'BEC & Executive Impersonation',
  PAYMENT_FRAUD: 'Payment Fraud Pattern',
  FINANCIAL_RECORD: 'Bank Details Present',
  LOOKALIKE_DOMAIN: 'Lookalike Domain',
  DOMAIN_INTELLIGENCE: 'Domain Intelligence',
  NETWORK_GEOLOCATION: 'Network Geolocation',
  UNKNOWN_TYPE: 'Other evidence',
};

export function getEvidenceCategoryLabel(cat: string): string {
  if (cat in EVIDENCE_CATEGORY_LABELS) {
    return EVIDENCE_CATEGORY_LABELS[cat as EvidenceCategory];
  }
  return 'Other evidence';
}

export const EvidenceItemSchema = z.object({
  evidence_id: z.string(),
  category: z.string(),
  description: z.string(),
  source: z.string(),
  parser_version: z.string(),
  provenance: z.string(),
  raw_data: z.record(z.string(), z.any()).default({}),
  defanged_data: z.record(z.string(), z.any()).default({}),
  severity: EvidenceSeveritySchema,
  created_at: z.string().optional(),
  unrecognized_type: z.string().optional(),
}).transform((item) => {
  if ((KNOWN_EVIDENCE_CATEGORIES as readonly string[]).includes(item.category)) {
    return {
      ...item,
      category: item.category as EvidenceCategory,
      unrecognized_type: undefined,
    };
  }
  console.warn(`[EvidenceParser] Unrecognized evidence type: ${item.category}`);
  return {
    ...item,
    unrecognized_type: item.category,
    category: 'UNKNOWN_TYPE' as const,
  };
});

export const FindingSchema = z.object({
  text: z.string(),
  evidence_ids: z.array(z.string()).default([]),
  severity: EvidenceSeveritySchema.optional(),
});

export const AgentReportSchema = z.object({
  agent_id: AgentIdSchema,
  round: z.number().int().min(1).max(2),
  protocol_version: z.string().default('1.0.0'),
  verdict: VerdictSchema,
  confidence: z.number().min(0).max(1),
  calibration_status: CalibrationStatusSchema,
  findings: z.array(FindingSchema).default([]),
  limitations: z.array(z.string()).default([]),
  availability: AvailabilityStatusSchema,
  availability_reason: z.string().nullable().optional(),
  model_identifiers: z.record(z.string(), z.any()).default({}),
  raw_output: z.record(z.string(), z.any()).nullable().optional(),
  revised_from_round1: z.boolean().nullable().optional(),
  created_at: z.string().optional(),
});

export const DebateMessageSchema = z.object({
  from_agent: z.string(),
  round: z.number().default(2),
  summary: z.string(),
  cited_evidence_ids: z.array(z.string()).default([]),
  created_at: z.string().optional(),
});

export const ConsensusResultSchema = z.object({
  final_verdict: ConsensusVerdictSchema,
  confidence: z.number().min(0).max(1),
  reasons: z.array(z.string()).default([]),
  partial: z.boolean().default(false),
  matched_rule_id: z.string(),
  agent_verdicts: z.record(z.string(), VerdictSchema.nullable()).default({}),
  prompt_injection_detected: z.boolean().default(false),
  risk_indicator: z.number().nullable().optional(),
  created_at: z.string().optional(),
});

export const GeoDatabaseInfoSchema = z.object({
  database_type: z.string().default('Unknown'),
  build_date: z.string().nullable().optional(),
  record_count: z.number().nullable().optional(),
});

export const GeoStatusSchema = z.object({
  state: z.enum(['OK', 'NO_PUBLIC_IPS', 'DB_NOT_CONFIGURED', 'LOOKUP_FAILED', 'PARTIAL']).default('DB_NOT_CONFIGURED'),
  public_ips_found: z.number().default(0),
  private_or_reserved_skipped: z.number().default(0),
  lookups_attempted: z.number().default(0),
  lookups_succeeded: z.number().default(0),
  database: z.record(z.string(), GeoDatabaseInfoSchema.nullable().optional()).nullable().optional(),
  database_age_warning: z.boolean().default(false),
  caveat: z.string().default(''),
});

export const GeoLocationResultSchema = z.object({
  ip: z.string(),
  country: z.string().nullable().optional(),
  country_code: z.string().nullable().optional(),
  region: z.string().nullable().optional(),
  city: z.string().nullable().optional(),
  latitude: z.number().nullable().optional(),
  longitude: z.number().nullable().optional(),
  accuracy_radius_km: z.number().nullable().optional(),
  asn: z.string().nullable().optional(),
  network_operator: z.string().nullable().optional(),
  is_country_level: z.boolean().default(false),
});

export const InvestigationStateSchema = z.object({
  investigation_id: z.string(),
  email_sha256: z.string(),
  receipt_time_utc: z.any().optional(),
  received_at: z.any().optional(),
  source: z.string().default('unknown'),
  parser_version: z.string().default('1.0.0'),
  from_address: z.string().nullable().optional(),
  from_masked: z.string().nullable().optional(),
  evidence: z.array(EvidenceItemSchema).default([]),
  reports: z.array(AgentReportSchema).default([]),
  debate_messages: z.array(DebateMessageSchema).default([]),
  final_result: ConsensusResultSchema.nullable().optional(),
  geo_status: GeoStatusSchema.nullable().optional(),
  state_hash: z.string().optional(),
});

export const InvestigationSummarySchema = z.object({
  investigation_id: z.string(),
  email_sha256: z.string(),
  receipt_time_utc: z.any().optional(),
  received_at: z.any().optional(),
  source: z.string().default('unknown'),
  parser_version: z.string().optional(),
  from_address: z.string().nullable().optional(),
  from_masked: z.string().nullable().optional(),
  final_verdict: ConsensusVerdictSchema.nullable().optional(),
  confidence: z.number().nullable().optional(),
  partial: z.boolean().default(false),
  matched_rule_id: z.string().optional(),
  prompt_injection_detected: z.boolean().default(false),
  evidence_count: z.number().default(0),
  reports_count: z.number().default(0),
  risk_indicator: z.number().nullable().optional(),
});

export const AgentStatusInfoSchema = z.object({
  agent_id: z.string(),
  name: z.string(),
  availability: AvailabilityStatusSchema,
  availability_reason: z.string().nullable().optional(),
  calibration_status: CalibrationStatusSchema,
  details: z.record(z.string(), z.any()).default({}),
});

export const HealthResponseSchema = z.object({
  status: z.string(),
  agents: z.array(AgentStatusInfoSchema),
  system_info: z.record(z.string(), z.any()).default({}),
});

export const ReadinessAgentSchema = z.object({
  ready: z.boolean(),
  trained: z.boolean().optional(),
  enabled: z.boolean().optional(),
  disclosure_required: z.boolean().optional(),
  cached: z.boolean().optional(),
  smoke_test_verdict: z.string().nullable().optional(),
  error: z.string().nullable().optional(),
});

export const AuthStatusSchema = z.object({
  auth_enabled: z.boolean(),
  authenticated: z.boolean(),
  notice: z.string().nullable().optional(),
});

export const BlocklistStatusSchema = z.object({
  configured: z.boolean(),
  total_indicators: z.number().default(0),
  sources: z.array(z.record(z.string(), z.any())).default([]),
  status_label: z.string().optional(),
});

export const RetentionStatusSchema = z.object({
  retention_days: z.number().default(30),
  enabled: z.boolean().default(true),
  tombstones_recorded: z.number().default(0),
  status_label: z.string().optional(),
});

export const ReadinessResponseSchema = z.object({
  ready: z.boolean(),
  timestamp_utc: z.string(),
  auth: z.record(z.string(), z.any()).optional(),
  blocklist: BlocklistStatusSchema.optional(),
  retention: RetentionStatusSchema.optional(),
  agents: z.record(z.string(), ReadinessAgentSchema).default({}),
});

export const ProgressResponseSchema = z.object({
  status: z.enum(['queued', 'processing', 'completed', 'failed']),
  progress_pct: z.number().min(0).max(100),
  stage: z.string(),
  investigation_id: z.string().optional(),
  final_verdict: z.string().nullable().optional(),
  confidence: z.number().nullable().optional(),
  error: z.string().nullable().optional(),
});

export const DecisionRuleInfoSchema = z.object({
  rule_id: z.string(),
  name: z.string(),
  description: z.string(),
  outcome: z.string(),
  confidence: z.number(),
  partial: z.boolean(),
});

export const SampleItemSchema = z.object({
  id: z.string(),
  filename: z.string(),
  category: z.string(),
});

export const RelatedInvestigationSchema = z.object({
  related_investigation_id: z.string(),
  subject: z.string().default(''),
  final_verdict: z.string().default('NEEDS_REVIEW'),
  correlation_strength: z.enum(['STRONG', 'WEAK']),
  shared_indicator_count: z.number().default(0),
  shared_indicators: z.array(z.object({
    type: z.string(),
    value: z.string(),
    is_noise: z.boolean().default(false),
  })).default([]),
  explanation: z.string(),
});

export const CaseNoteSchema = z.object({
  id: z.number().optional(),
  case_id: z.string(),
  analyst_id: z.string(),
  note_text: z.string(),
  created_at_utc: z.string(),
});

export const CaseSchema = z.object({
  case_id: z.string(),
  title: z.string(),
  status: z.enum(['open', 'investigating', 'closed']),
  created_at_utc: z.string(),
  updated_at_utc: z.string(),
  suggested_campaign_name: z.string().nullable().optional(),
  campaign_confirmed: z.number().default(0),
  investigations: z.array(z.object({
    investigation_id: z.string(),
    attached_at_utc: z.string(),
  })).default([]),
  notes: z.array(CaseNoteSchema).default([]),
  investigation_count: z.number().optional(),
  note_count: z.number().optional(),
  shared_infrastructure: z.object({
    shared_domains: z.array(z.string()).default([]),
    shared_ips: z.array(z.string()).default([]),
    shared_attachment_hashes: z.array(z.string()).default([]),
    shared_url_hosts: z.array(z.string()).default([]),
  }).optional(),
});

export const DomainIntelStatusSchema = z.object({
  enabled: z.boolean(),
  disclosure_notice: z.string(),
  policy: z.string(),
  allowed_protocols: z.array(z.string()).default([]),
  forbidden_protocols: z.array(z.string()).default([]),
  bounds: z.record(z.string(), z.any()).default({}),
});

export const DomainLookupStatusSchema = z.enum([
  'OK',
  'NXDOMAIN',
  'NO_RECORDS',
  'TIMEOUT',
  'RESOLVER_UNAVAILABLE',
  'RDAP_UNAVAILABLE',
  'BLOCKED_PRIVATE_ADDRESS',
  'ERROR',
]);
export type DomainLookupStatus = z.infer<typeof DomainLookupStatusSchema>;

export const DomainLookupResultSchema = z.object({
  domain: z.string(),
  status: DomainLookupStatusSchema,
  reason: z.string(),
  queried_at_utc: z.string(),
  dns: z.record(z.string(), z.any()).default({}),
  rdap: z.record(z.string(), z.any()).default({}),
});
export type DomainLookupResult = z.infer<typeof DomainLookupResultSchema>;

export const DomainEnrichmentResponseSchema = z.object({
  status: z.string(),
  state: z.string(),
  request_id: z.string(),
  investigation_id: z.string(),
  enriched_evidence_count: z.number().default(0),
  results: z.array(DomainLookupResultSchema).default([]),
  new_evidence: z.array(EvidenceItemSchema).default([]),
  state_hash: z.string().nullable().optional(),
});
export type DomainEnrichmentResponse = z.infer<typeof DomainEnrichmentResponseSchema>;

export const RelayHopSchema = z.object({
  hop_number: z.number(),
  from_host: z.string(),
  by_host: z.string(),
  ip: z.string().nullable().optional(),
  defanged_ip: z.string().nullable().optional(),
  timestamp_utc: z.string().nullable().optional(),
  delay_seconds: z.number().default(0),
  flags: z.object({
    is_private_ip: z.boolean().default(false),
    timestamp_out_of_order: z.boolean().default(false),
    from_by_mismatch: z.boolean().default(false),
  }),
  is_earliest_reliable_public_ip: z.boolean().default(false),
  raw_header: z.string().default(''),
});

export const RelayTraceSchema = z.object({
  total_hops: z.number(),
  hops: z.array(RelayHopSchema),
  forgery_caveat: z.string(),
  earliest_reliable_ip: z.string().nullable().optional(),
});

export const AlertItemSchema = z.object({
  alert_id: z.string(),
  investigation_id: z.string(),
  severity: z.string(),
  title: z.string(),
  description: z.string(),
  acknowledged: z.boolean(),
  created_at_utc: z.string(),
  acknowledged_at_utc: z.string().nullable().optional(),
});

// =====================================================================
// 2. TypeScript Types Inferred from Zod
// =====================================================================

export type Verdict = z.infer<typeof VerdictSchema>;
export type ConsensusVerdict = z.infer<typeof ConsensusVerdictSchema>;
export type CalibrationStatus = z.infer<typeof CalibrationStatusSchema>;
export type AvailabilityStatus = z.infer<typeof AvailabilityStatusSchema>;
export type EvidenceSeverity = z.infer<typeof EvidenceSeveritySchema>;

export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;
export type Finding = z.infer<typeof FindingSchema>;
export type AgentReport = z.infer<typeof AgentReportSchema>;
export type DebateMessage = z.infer<typeof DebateMessageSchema>;
export type ConsensusResult = z.infer<typeof ConsensusResultSchema>;
export type InvestigationState = z.infer<typeof InvestigationStateSchema>;
export type InvestigationSummary = z.infer<typeof InvestigationSummarySchema>;
export type AgentStatusInfo = z.infer<typeof AgentStatusInfoSchema>;
export type HealthResponse = z.infer<typeof HealthResponseSchema>;
export type ReadinessResponse = z.infer<typeof ReadinessResponseSchema>;
export type ProgressResponse = z.infer<typeof ProgressResponseSchema>;
export type DecisionRuleInfo = z.infer<typeof DecisionRuleInfoSchema>;
export type SampleItem = z.infer<typeof SampleItemSchema>;
export type AuthStatus = z.infer<typeof AuthStatusSchema>;
export type BlocklistStatus = z.infer<typeof BlocklistStatusSchema>;
export type RetentionStatus = z.infer<typeof RetentionStatusSchema>;
export type RelatedInvestigation = z.infer<typeof RelatedInvestigationSchema>;
export type CaseNote = z.infer<typeof CaseNoteSchema>;
export type Case = z.infer<typeof CaseSchema>;
export type DomainIntelStatus = z.infer<typeof DomainIntelStatusSchema>;
export type RelayHop = z.infer<typeof RelayHopSchema>;
export type RelayTrace = z.infer<typeof RelayTraceSchema>;
export type AlertItem = z.infer<typeof AlertItemSchema>;
export type GeoDatabaseInfo = z.infer<typeof GeoDatabaseInfoSchema>;
export type GeoStatus = z.infer<typeof GeoStatusSchema>;
export type GeoLocationResult = z.infer<typeof GeoLocationResultSchema>;

export const BootstrapMetricCISchema = z.object({
  point: z.number(),
  ci_low: z.number(),
  ci_high: z.number(),
});
export type BootstrapMetricCI = z.infer<typeof BootstrapMetricCISchema>;

export const BaselineAgentSummarySchema = z.object({
  status: z.string(),
  reason: z.string().nullable().optional(),
  calibration_status: z.string().optional(),
  total_examples: z.number().optional(),
  answered: z.number().optional(),
  abstained: z.number().optional(),
  accuracy: BootstrapMetricCISchema.nullable().optional(),
  macro_f1: BootstrapMetricCISchema.nullable().optional(),
  binary_f1: BootstrapMetricCISchema.nullable().optional(),
  phishing_fn_rate: BootstrapMetricCISchema.nullable().optional(),
  legitimate_fp_rate: BootstrapMetricCISchema.nullable().optional(),
  latency: z
    .object({
      median_ms: z.number().nullable().optional(),
      p95_ms: z.number().nullable().optional(),
      device: z.string().optional(),
    })
    .nullable()
    .optional(),
  laya_chunking: z
    .object({
      emails_chunked: z.number(),
      total_chunks: z.number(),
      total_excluded_tokens: z.number(),
      median_excluded_tokens: z.number(),
    })
    .nullable()
    .optional(),
});
export type BaselineAgentSummary = z.infer<typeof BaselineAgentSummarySchema>;

export const BaselineEvaluationStatusSchema = z.object({
  evaluated: z.boolean(),
  latest_run: z
    .object({
      run_id: z.string(),
      created_at_utc: z.string(),
      test_count: z.number(),
      split_hash: z.string(),
      datasets: z.array(
        z.object({
          name: z.string(),
          source_name: z.string(),
          kept_rows: z.number(),
          year: z.number().nullable().optional(),
          synthetic: z.boolean().optional(),
        })
      ),
      limited: z.boolean(),
      limited_reasons: z.array(z.string()).default([]),
      label_mismatches_count: z.number().default(0),
      agents: z.object({
        ml: BaselineAgentSummarySchema,
        laya: BaselineAgentSummarySchema,
      }),
    })
    .nullable(),
  caveat: z.string(),
});
export type BaselineEvaluationStatus = z.infer<typeof BaselineEvaluationStatusSchema>;

// =====================================================================
// 3. User-Facing Mappings and Text Rules
// =====================================================================

export const VERDICT_LABELS: Record<string, string> = {
  PHISHING: 'Phishing',
  SPAM: 'Spam',
  SUSPICIOUS: 'Suspicious',
  LEGITIMATE: 'No threat indicators found',
  NEEDS_REVIEW: 'Needs review',
  ABSTAIN: 'Abstained / Unavailable',
};

export function getVerdictLabel(v: string | null | undefined): string {
  if (!v) return 'Unknown';
  return VERDICT_LABELS[v.toUpperCase()] || v;
}

export function getCalibrationLabel(status: CalibrationStatus | string): string {
  if (status === 'UNVALIDATED') {
    return 'Unvalidated score, not a probability';
  }
  if (status === 'DEMO_ONLY') {
    return 'Demo model only (synthetic demo data)';
  }
  if (status === 'VALIDATED') {
    return 'Benchmark validated';
  }
  return status;
}

export function getAvailabilityLabel(status: AvailabilityStatus | string): string {
  if (status === 'AVAILABLE') return 'Available & resident';
  if (status === 'DEGRADED') return 'Degraded / Rate limited';
  if (status === 'UNAVAILABLE') return 'Unavailable / Offline';
  return status;
}
