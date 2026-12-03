import {
  HealthResponse,
  HealthResponseSchema,
  InvestigationState,
  InvestigationStateSchema,
  InvestigationSummary,
  InvestigationSummarySchema,
  ProgressResponse,
  ProgressResponseSchema,
  ReadinessResponse,
  ReadinessResponseSchema,
  DecisionRuleInfo,
  DecisionRuleInfoSchema,
  SampleItem,
  SampleItemSchema,
  AuthStatus,
  AuthStatusSchema,
  BlocklistStatus,
  BlocklistStatusSchema,
  RetentionStatus,
  RetentionStatusSchema,
  RelatedInvestigation,
  RelatedInvestigationSchema,
  Case,
  CaseSchema,
  CaseNote,
  CaseNoteSchema,
  DomainIntelStatus,
  DomainIntelStatusSchema,
  DomainEnrichmentResponse,
  DomainEnrichmentResponseSchema,
  RelayTrace,
  RelayTraceSchema,
  AlertItem,
  AlertItemSchema,
  BaselineEvaluationStatus,
  BaselineEvaluationStatusSchema,
} from './types';
import { z } from 'zod';

export class ApiError extends Error {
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

export function getStoredAuthToken(): string | null {
  try {
    return localStorage.getItem('threat_platform_token');
  } catch {
    return null;
  }
}

export function setStoredAuthToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem('threat_platform_token', token);
    } else {
      localStorage.removeItem('threat_platform_token');
    }
  } catch {}
}

async function request<T>(
  url: string,
  options: RequestInit,
  schema: z.ZodType<T>
): Promise<T> {
  const token = getStoredAuthToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const reqOptions: RequestInit = {
    ...options,
    headers,
    credentials: 'include', // Include HttpOnly cookies
  };

  let response: Response;
  try {
    response = await fetch(url, reqOptions);
  } catch (err: any) {
    throw new ApiError(
      `Network connection failed: ${err.message || 'Server unreachable at 127.0.0.1'}`
    );
  }

  if (response.status === 401) {
    setStoredAuthToken(null);
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('auth-unauthorized'));
    }
    throw new ApiError('Authentication required. Please log in.', 401);
  }

  if (!response.ok) {
    let detailMsg = `HTTP Error ${response.status}`;
    try {
      const errorJson = await response.json();
      if (errorJson.detail) {
        detailMsg = typeof errorJson.detail === 'string'
          ? errorJson.detail
          : JSON.stringify(errorJson.detail);
      }
    } catch {
      // Non-json error
    }
    throw new ApiError(detailMsg, response.status);
  }

  let data: any;
  try {
    data = await response.json();
  } catch (err: any) {
    throw new ApiError(`Invalid JSON response: ${err.message}`, response.status);
  }

  const parseResult = schema.safeParse(data);
  if (!parseResult.success) {
    console.error('API Response Schema Validation Failure:', parseResult.error.format());
    throw new ApiError(
      `Received unexpected response structure from API: ${parseResult.error.issues[0]?.message || 'Schema mismatch'}`,
      response.status,
      parseResult.error
    );
  }

  return parseResult.data;
}

export const api = {
  // =========================================================================
  // Auth Endpoints
  // =========================================================================

  async getAuthStatus(): Promise<AuthStatus> {
    return request('/api/auth/status', { method: 'GET' }, AuthStatusSchema);
  },

  async login(password: string): Promise<{ token: string; authenticated: boolean }> {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ password }),
    });

    if (!res.ok) {
      let msg = 'Login failed';
      try {
        const j = await res.json();
        if (j.detail) msg = j.detail;
      } catch {}
      throw new ApiError(msg, res.status);
    }

    const data = await res.json();
    setStoredAuthToken(data.token);
    return data;
  },

  async logout(): Promise<void> {
    try {
      const token = getStoredAuthToken();
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        credentials: 'include',
      });
    } finally {
      setStoredAuthToken(null);
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('auth-logout'));
      }
    }
  },

  // =========================================================================
  // Blocklist Endpoints
  // =========================================================================

  async getBlocklistStatus(): Promise<BlocklistStatus> {
    return request('/api/blocklist/status', { method: 'GET' }, BlocklistStatusSchema);
  },

  async importBlocklist(file: File): Promise<any> {
    const formData = new FormData();
    formData.append('file', file);
    const token = getStoredAuthToken();
    const res = await fetch('/api/blocklist/import', {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
      body: formData,
    });
    if (!res.ok) {
      let msg = 'Failed to import blocklist';
      try {
        const j = await res.json();
        if (j.detail) msg = j.detail;
      } catch {}
      throw new ApiError(msg, res.status);
    }
    return res.json();
  },

  async clearBlocklist(): Promise<void> {
    const token = getStoredAuthToken();
    const res = await fetch('/api/blocklist', {
      method: 'DELETE',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!res.ok) throw new ApiError('Failed to clear blocklist', res.status);
  },

  // =========================================================================
  // Retention Endpoints
  // =========================================================================

  async getRetentionStatus(): Promise<RetentionStatus> {
    return request('/api/retention/status', { method: 'GET' }, RetentionStatusSchema);
  },

  async triggerRetentionPurge(retentionDays?: number): Promise<any> {
    const token = getStoredAuthToken();
    const url = retentionDays !== undefined
      ? `/api/retention/purge?retention_days=${retentionDays}`
      : '/api/retention/purge';
    const res = await fetch(url, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!res.ok) throw new ApiError('Failed to trigger retention purge', res.status);
    return res.json();
  },

  // =========================================================================
  // Core Platform Endpoints
  // =========================================================================

  async getHealth(): Promise<HealthResponse> {
    return request('/api/health', { method: 'GET' }, HealthResponseSchema);
  },

  async getReadiness(): Promise<ReadinessResponse> {
    return request('/api/ready', { method: 'GET' }, ReadinessResponseSchema);
  },

  async listInvestigations(): Promise<InvestigationSummary[]> {
    return request('/api/investigations', { method: 'GET' }, z.array(InvestigationSummarySchema));
  },

  async getInvestigation(id: string): Promise<InvestigationState> {
    return request(`/api/investigations/${id}`, { method: 'GET' }, InvestigationStateSchema);
  },

  async deleteInvestigation(id: string): Promise<{ status: string; message: string }> {
    const token = getStoredAuthToken();
    const res = await fetch(`/api/investigations/${id}`, {
      method: 'DELETE',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!res.ok) {
      let msg = 'Failed to delete investigation';
      try {
        const j = await res.json();
        if (j.detail) msg = j.detail;
      } catch {}
      throw new ApiError(msg, res.status);
    }
    return res.json();
  },

  getExportUrl(id: string): string {
    return `/api/investigations/${id}/export`;
  },

  async investigateText(rawEmail: string, redactGemini: boolean = true): Promise<InvestigationState> {
    return request(
      '/api/investigate',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          raw_email: rawEmail,
          source_label: 'ui_text_input',
          redact_gemini: redactGemini,
        }),
      },
      InvestigationStateSchema
    );
  },

  async investigateFile(file: File): Promise<InvestigationState> {
    const formData = new FormData();
    formData.append('file', file);
    return request(
      '/api/investigate/file',
      {
        method: 'POST',
        body: formData,
      },
      InvestigationStateSchema
    );
  },

  async submitAsync(rawEmail: string, redactGemini: boolean = true): Promise<{ task_id: string; message: string }> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch('/api/submit', {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({
        raw_email: rawEmail,
        source_label: 'ui_async_submit',
        redact_gemini: redactGemini,
      }),
    });
    if (!res.ok) {
      let msg = 'Failed to submit investigation';
      try {
        const j = await res.json();
        if (j.detail) msg = j.detail;
      } catch {}
      throw new ApiError(msg, res.status);
    }
    return res.json();
  },

  async getProgress(taskId: string): Promise<ProgressResponse> {
    return request(`/api/progress/${taskId}`, { method: 'GET' }, ProgressResponseSchema);
  },

  async listSamples(): Promise<SampleItem[]> {
    return request('/api/samples', { method: 'GET' }, z.array(SampleItemSchema));
  },

  async getSampleContent(sampleId: string): Promise<string> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`/api/samples/${sampleId}`, { headers, credentials: 'include' });
    if (!res.ok) throw new ApiError('Failed to load sample content', res.status);
    const data = await res.json();
    return data.content || '';
  },

  async getDecisionTable(): Promise<DecisionRuleInfo[]> {
    return request('/api/decision-table', { method: 'GET' }, z.array(DecisionRuleInfoSchema));
  },

  // =========================================================================
  // Correlation & Related Investigations
  // =========================================================================

  async getRelatedInvestigations(investigationId: string): Promise<RelatedInvestigation[]> {
    return request(`/api/investigations/${investigationId}/related`, { method: 'GET' }, z.array(RelatedInvestigationSchema));
  },

  async getRelayTrace(investigationId: string): Promise<RelayTrace> {
    return request(`/api/investigations/${investigationId}/relay-trace`, { method: 'GET' }, RelayTraceSchema);
  },

  // =========================================================================
  // Domain Intelligence Enrichment
  // =========================================================================

  async getDomainIntelStatus(): Promise<DomainIntelStatus> {
    return request('/api/domain-intel/status', { method: 'GET' }, DomainIntelStatusSchema);
  },

  async getBaselineEvaluation(): Promise<BaselineEvaluationStatus> {
    return request('/api/evaluation/baseline', { method: 'GET' }, BaselineEvaluationStatusSchema);
  },

  async enrichDomains(investigationId: string, confirmDisclosure: boolean): Promise<DomainEnrichmentResponse> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/investigations/${investigationId}/enrich-domains`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ confirm_disclosure: confirmDisclosure }),
    });

    if (!res.ok) {
      let msg = 'Domain enrichment request failed';
      let requestId: string | undefined;
      let errorCode: string | undefined;
      try {
        const j = await res.json();
        requestId = j.request_id || j.detail?.request_id;
        errorCode = j.error_code || j.detail?.error_code;
        if (errorCode === 'DOMAIN_INTEL_DISABLED') {
          msg = 'Domain intelligence is disabled. See docs/DOMAIN_INTEL.md for setup instructions.';
        } else if (typeof j.detail === 'string') {
          msg = j.detail;
        } else if (j.detail && typeof j.detail === 'object') {
          msg = j.detail.message || msg;
        } else if (j.message) {
          msg = j.message;
        }
      } catch {}
      throw new ApiError(msg, res.status, undefined, requestId, errorCode);
    }

    const data = await res.json();
    const parsed = DomainEnrichmentResponseSchema.safeParse(data);
    if (!parsed.success) {
      throw new ApiError('Unexpected response format from domain enrichment service', res.status);
    }
    return parsed.data;
  },

  // =========================================================================
  // Cases & Campaign Tracking
  // =========================================================================

  async listCases(statusFilter?: string): Promise<Case[]> {
    const q = statusFilter ? `?status_filter=${encodeURIComponent(statusFilter)}` : '';
    return request(`/api/cases${q}`, { method: 'GET' }, z.array(CaseSchema));
  },

  async getCase(caseId: string): Promise<Case> {
    return request(`/api/cases/${caseId}`, { method: 'GET' }, CaseSchema);
  },

  async createCase(title: string, investigationIds: string[] = [], suggestedCampaign?: string): Promise<Case> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch('/api/cases', {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({
        title,
        investigation_ids: investigationIds,
        suggested_campaign_name: suggestedCampaign || null,
      }),
    });

    if (!res.ok) {
      let msg = 'Failed to create case';
      try {
        const j = await res.json();
        if (j.detail) msg = j.detail;
      } catch {}
      throw new ApiError(msg, res.status);
    }
    return CaseSchema.parse(await res.json());
  },

  async updateCaseStatus(caseId: string, newStatus: string): Promise<any> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/cases/${caseId}/status`, {
      method: 'PATCH',
      headers,
      credentials: 'include',
      body: JSON.stringify({ status: newStatus }),
    });

    if (!res.ok) throw new ApiError('Failed to update case status', res.status);
    return res.json();
  },

  async attachInvestigationToCase(caseId: string, investigationId: string): Promise<any> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/cases/${caseId}/investigations`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ investigation_id: investigationId }),
    });

    if (!res.ok) throw new ApiError('Failed to attach investigation', res.status);
    return res.json();
  },

  async detachInvestigationFromCase(caseId: string, investigationId: string): Promise<any> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/cases/${caseId}/investigations/${investigationId}`, {
      method: 'DELETE',
      headers,
      credentials: 'include',
    });

    if (!res.ok) throw new ApiError('Failed to detach investigation', res.status);
    return res.json();
  },

  async addCaseNote(caseId: string, analystId: string, noteText: string): Promise<CaseNote> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/cases/${caseId}/notes`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ analyst_id: analystId, note_text: noteText }),
    });

    if (!res.ok) throw new ApiError('Failed to add case note', res.status);
    return CaseNoteSchema.parse(await res.json());
  },

  async confirmCaseCampaign(caseId: string, campaignName: string): Promise<any> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/cases/${caseId}/confirm-campaign`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ campaign_name: campaignName }),
    });

    if (!res.ok) throw new ApiError('Failed to confirm campaign', res.status);
    return res.json();
  },

  // =========================================================================
  // Alerts & Notifications
  // =========================================================================

  async listAlerts(acknowledged?: boolean): Promise<AlertItem[]> {
    const q = acknowledged !== undefined ? `?acknowledged=${acknowledged}` : '';
    return request(`/api/alerts${q}`, { method: 'GET' }, z.array(AlertItemSchema));
  },

  async acknowledgeAlert(alertId: string): Promise<any> {
    const token = getStoredAuthToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`/api/alerts/${alertId}/acknowledge`, {
      method: 'POST',
      headers,
      credentials: 'include',
    });

    if (!res.ok) throw new ApiError('Failed to acknowledge alert', res.status);
    return res.json();
  },

  async getAlertsStatus(): Promise<any> {
    return request('/api/alerts/status', { method: 'GET' }, z.record(z.string(), z.any()));
  },

  async getGeoIPStatus(): Promise<any> {
    return request('/api/geoip/status', { method: 'GET' }, z.record(z.string(), z.any()));
  },
};
