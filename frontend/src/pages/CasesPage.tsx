import React, { useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import { Case, CaseNote } from '../api/types';
import {
  Briefcase,
  Plus,
  Server,
  Download,
  Link as LinkIcon,
  Unlink,
  MessageSquare,
  ShieldAlert,
  Loader2,
  X,
  FileText,
  CheckCircle,
} from 'lucide-react';
import { useRouter } from '../router';

export const CasesPage: React.FC = () => {
  const { navigate } = useRouter();
  const [cases, setCases] = useState<Case[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');

  // Active selected case for detail view
  const [selectedCase, setSelectedCase] = useState<Case | null>(null);
  const [loadingCase, setLoadingCase] = useState(false);

  // New Case Modal
  const [showNewModal, setShowNewModal] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newCampaign, setNewCampaign] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  // Add Note Form
  const [noteContent, setNoteContent] = useState('');
  const [noteAuthor, setNoteAuthor] = useState('analyst');
  const [submittingNote, setSubmittingNote] = useState(false);

  // Campaign confirmation form
  const [campaignName, setCampaignName] = useState('');
  const [confirmingCampaign, setConfirmingCampaign] = useState(false);

  // Attach investigation form
  const [attachInvId, setAttachInvId] = useState('');
  const [attachingInv, setAttachingInv] = useState(false);

  const fetchCases = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.listCases(statusFilter === 'all' ? undefined : statusFilter);
      setCases(data);
    } catch (err: any) {
      setError(err instanceof ApiError ? err.message : 'Failed to load cases.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCases();
  }, [statusFilter]);

  const handleSelectCase = async (caseId: string) => {
    setLoadingCase(true);
    try {
      const c = await api.getCase(caseId);
      setSelectedCase(c);
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to load case details.');
    } finally {
      setLoadingCase(false);
    }
  };

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setCreatingCase(true);
    try {
      const newCase = await api.createCase(newTitle.trim(), [], newCampaign.trim() || undefined);
      setShowNewModal(false);
      setNewTitle('');
      setNewCampaign('');
      await fetchCases();
      setSelectedCase(newCase);
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to create case.');
    } finally {
      setCreatingCase(false);
    }
  };

  const handleStatusChange = async (newStatus: 'open' | 'investigating' | 'closed') => {
    if (!selectedCase) return;
    try {
      await api.updateCaseStatus(selectedCase.case_id, newStatus);
      const updated = await api.getCase(selectedCase.case_id);
      setSelectedCase(updated);
      await fetchCases();
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to update status.');
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCase || !noteContent.trim()) return;
    setSubmittingNote(true);
    try {
      await api.addCaseNote(
        selectedCase.case_id,
        noteAuthor.trim() || 'analyst',
        noteContent.trim()
      );
      const updated = await api.getCase(selectedCase.case_id);
      setSelectedCase(updated);
      setNoteContent('');
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to add note.');
    } finally {
      setSubmittingNote(false);
    }
  };

  const handleConfirmCampaign = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCase || !campaignName.trim()) return;
    setConfirmingCampaign(true);
    try {
      await api.confirmCaseCampaign(selectedCase.case_id, campaignName.trim());
      const updated = await api.getCase(selectedCase.case_id);
      setSelectedCase(updated);
      setCampaignName('');
      await fetchCases();
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to confirm campaign.');
    } finally {
      setConfirmingCampaign(false);
    }
  };

  const handleAttachInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCase || !attachInvId.trim()) return;
    setAttachingInv(true);
    try {
      await api.attachInvestigationToCase(selectedCase.case_id, attachInvId.trim());
      const updated = await api.getCase(selectedCase.case_id);
      setSelectedCase(updated);
      setAttachInvId('');
      await fetchCases();
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to attach investigation.');
    } finally {
      setAttachingInv(false);
    }
  };

  const handleDetachInvestigation = async (invId: string) => {
    if (!selectedCase) return;
    if (!confirm(`Are you sure you want to detach investigation ${invId} from this case?`)) return;
    try {
      await api.detachInvestigationFromCase(selectedCase.case_id, invId);
      const updated = await api.getCase(selectedCase.case_id);
      setSelectedCase(updated);
      await fetchCases();
    } catch (err: any) {
      alert(err instanceof ApiError ? err.message : 'Failed to detach investigation.');
    }
  };

  const handleExportCase = () => {
    if (!selectedCase) return;
    window.open(`/api/cases/${selectedCase.case_id}/export`, '_blank');
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'open':
        return <span style={{ padding: '3px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, backgroundColor: '#fef3c7', color: '#b45309' }}>OPEN</span>;
      case 'investigating':
        return <span style={{ padding: '3px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, backgroundColor: '#e0f2fe', color: '#0369a1' }}>INVESTIGATING</span>;
      case 'closed':
        return <span style={{ padding: '3px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, backgroundColor: '#dcfce7', color: '#15803d' }}>CLOSED</span>;
      default:
        return <span>{status}</span>;
    }
  };

  return (
    <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '24px' }}>
      {/* Header */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '24px',
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: '24px', fontWeight: 700, color: 'var(--text-main, #1e293b)' }}>
            Case Management & Shared Infrastructure
          </h1>
          <p style={{ margin: '4px 0 0 0', fontSize: '14px', color: 'var(--text-muted, #64748b)' }}>
            Correlate related investigations sharing attack infrastructure, track analyst notes, and group campaigns.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowNewModal(true)}
          style={{
            padding: '8px 16px',
            backgroundColor: 'var(--primary, #2563eb)',
            color: '#ffffff',
            border: 'none',
            borderRadius: '6px',
            fontWeight: 600,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <Plus size={16} />
          New Case
        </button>
      </div>

      {/* Filter Tabs */}
      <div
        style={{
          display: 'flex',
          gap: '8px',
          marginBottom: '20px',
          borderBottom: '1px solid var(--border-light, #e2e8f0)',
          paddingBottom: '12px',
        }}
      >
        {(['all', 'open', 'investigating', 'closed'] as const).map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => setStatusFilter(s)}
            style={{
              padding: '6px 14px',
              fontSize: '13px',
              fontWeight: 600,
              textTransform: 'capitalize',
              backgroundColor: statusFilter === s ? 'var(--primary-subtle, #eff6ff)' : 'transparent',
              color: statusFilter === s ? 'var(--primary, #1d4ed8)' : 'var(--text-muted, #64748b)',
              border: statusFilter === s ? '1px solid #bfdbfe' : '1px solid transparent',
              borderRadius: '6px',
              cursor: 'pointer',
            }}
          >
            {s}
          </button>
        ))}
      </div>

      {/* Layout */}
      <div style={{ display: 'grid', gridTemplateColumns: selectedCase ? '1fr 1.3fr' : '1fr', gap: '24px' }}>
        {/* Cases List */}
        <div>
          {loading ? (
            <div style={{ textAlign: 'center', padding: '40px', color: '#64748b' }}>
              <Loader2 className="animate-spin" size={24} style={{ margin: '0 auto 8px auto' }} />
              Loading cases...
            </div>
          ) : error ? (
            <div style={{ padding: '16px', backgroundColor: '#fef2f2', color: '#b91c1c', borderRadius: '6px' }}>
              {error}
            </div>
          ) : cases.length === 0 ? (
            <div
              style={{
                padding: '48px',
                textAlign: 'center',
                backgroundColor: '#ffffff',
                borderRadius: '8px',
                border: '1px solid #e2e8f0',
                color: '#64748b',
              }}
            >
              <Briefcase size={36} color="#94a3b8" style={{ margin: '0 auto 12px auto' }} />
              <p style={{ margin: 0, fontWeight: 600 }}>No cases found</p>
              <p style={{ margin: '4px 0 0 0', fontSize: '13px' }}>
                Create a case to group investigations sharing technical infrastructure.
              </p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {cases.map((c) => (
                <div
                  key={c.case_id}
                  onClick={() => handleSelectCase(c.case_id)}
                  style={{
                    padding: '16px',
                    backgroundColor: selectedCase?.case_id === c.case_id ? '#eff6ff' : '#ffffff',
                    border:
                      selectedCase?.case_id === c.case_id ? '1.5px solid #2563eb' : '1px solid #e2e8f0',
                    borderRadius: '8px',
                    cursor: 'pointer',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                    <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 600, color: '#1e293b' }}>
                      {c.title}
                    </h3>
                    {getStatusBadge(c.status)}
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '16px',
                      fontSize: '12px',
                      color: '#64748b',
                      marginTop: '8px',
                    }}
                  >
                    <code>{c.case_id}</code>
                    <span>{c.investigations?.length || c.investigation_count || 0} investigations</span>
                    {c.suggested_campaign_name && (
                      <span
                        style={{
                          backgroundColor: '#f1f5f9',
                          padding: '2px 6px',
                          borderRadius: '4px',
                          color: '#475569',
                        }}
                      >
                        Campaign: {c.suggested_campaign_name}
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Selected Case Detail */}
        {selectedCase && (
          <div
            style={{
              backgroundColor: '#ffffff',
              borderRadius: '8px',
              border: '1px solid #e2e8f0',
              padding: '24px',
              position: 'relative',
            }}
          >
            <button
              type="button"
              onClick={() => setSelectedCase(null)}
              style={{
                position: 'absolute',
                top: '16px',
                right: '16px',
                background: 'none',
                border: 'none',
                cursor: 'pointer',
                color: '#94a3b8',
              }}
              aria-label="Close case drawer"
            >
              <X size={20} />
            </button>

            {/* Title & Status Bar */}
            <div style={{ paddingRight: '32px', marginBottom: '16px' }}>
              <div style={{ fontSize: '11px', color: '#64748b', marginBottom: '4px' }}>
                <code>{selectedCase.case_id}</code> • Created {new Date(selectedCase.created_at_utc).toLocaleString()}
              </div>
              <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 700, color: '#1e293b' }}>
                {selectedCase.title}
              </h2>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginTop: '10px' }}>
                <span style={{ fontSize: '13px', color: '#64748b' }}>Status:</span>
                <select
                  value={selectedCase.status}
                  onChange={(e) =>
                    handleStatusChange(e.target.value as 'open' | 'investigating' | 'closed')
                  }
                  style={{
                    padding: '4px 8px',
                    borderRadius: '4px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                    fontWeight: 600,
                  }}
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="closed">Closed</option>
                </select>
                <button
                  type="button"
                  onClick={handleExportCase}
                  style={{
                    marginLeft: 'auto',
                    padding: '4px 10px',
                    fontSize: '12px',
                    border: '1px solid #cbd5e1',
                    borderRadius: '4px',
                    backgroundColor: '#f8fafc',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontWeight: 600,
                  }}
                >
                  <Download size={13} />
                  Export Case JSON
                </button>
              </div>
            </div>

            {/* Campaign Association (Analyst Confirmed) */}
            <div
              style={{
                padding: '12px 16px',
                backgroundColor: '#f8fafc',
                borderRadius: '6px',
                marginBottom: '16px',
                border: '1px solid #e2e8f0',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                <Server size={16} color="#475569" />
                <strong style={{ fontSize: '13px', color: '#334155' }}>
                  Campaign Association (Analyst Confirmed)
                </strong>
              </div>
              {selectedCase.suggested_campaign_name && selectedCase.campaign_confirmed ? (
                <div style={{ fontSize: '13px', color: '#166534', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <CheckCircle size={15} />
                  Confirmed Campaign: <strong>{selectedCase.suggested_campaign_name}</strong>
                </div>
              ) : selectedCase.suggested_campaign_name ? (
                <div>
                  <div style={{ fontSize: '13px', color: '#1e293b', marginBottom: '6px' }}>
                    Suggested Campaign: <strong>{selectedCase.suggested_campaign_name}</strong>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setCampaignName(selectedCase.suggested_campaign_name || '');
                      handleConfirmCampaign({ preventDefault: () => {} } as any);
                    }}
                    style={{
                      padding: '4px 10px',
                      fontSize: '12px',
                      backgroundColor: '#2563eb',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '4px',
                      cursor: 'pointer',
                      fontWeight: 600,
                    }}
                  >
                    Confirm Suggested Campaign
                  </button>
                </div>
              ) : (
                <form
                  onSubmit={handleConfirmCampaign}
                  style={{ display: 'flex', gap: '8px', marginTop: '6px' }}
                >
                  <input
                    type="text"
                    placeholder="Enter campaign cluster name..."
                    value={campaignName}
                    onChange={(e) => setCampaignName(e.target.value)}
                    style={{
                      flex: 1,
                      padding: '4px 8px',
                      fontSize: '12px',
                      borderRadius: '4px',
                      border: '1px solid #cbd5e1',
                    }}
                  />
                  <button
                    type="submit"
                    disabled={confirmingCampaign || !campaignName.trim()}
                    style={{
                      padding: '4px 10px',
                      fontSize: '12px',
                      backgroundColor: '#2563eb',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '4px',
                      cursor: 'pointer',
                      fontWeight: 600,
                    }}
                  >
                    Confirm Campaign
                  </button>
                </form>
              )}
            </div>

            {/* Shared Infrastructure Summary Card */}
            {selectedCase.shared_infrastructure && (
              <div
                style={{
                  padding: '12px 16px',
                  backgroundColor: '#f1f5f9',
                  borderRadius: '6px',
                  marginBottom: '16px',
                  border: '1px solid #cbd5e1',
                }}
              >
                <h4 style={{ margin: '0 0 8px 0', fontSize: '13px', fontWeight: 700, color: '#1e293b' }}>
                  Aggregated Shared Infrastructure
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '12px' }}>
                  <div>
                    <span style={{ color: '#64748b', display: 'block' }}>Shared Domains:</span>
                    <strong style={{ color: '#1e293b' }}>
                      {selectedCase.shared_infrastructure.shared_domains?.length || 0}
                    </strong>
                    {selectedCase.shared_infrastructure.shared_domains && selectedCase.shared_infrastructure.shared_domains.length > 0 && (
                      <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#334155' }}>
                        {selectedCase.shared_infrastructure.shared_domains.join(', ')}
                      </div>
                    )}
                  </div>
                  <div>
                    <span style={{ color: '#64748b', display: 'block' }}>Shared Public IPs:</span>
                    <strong style={{ color: '#1e293b' }}>
                      {selectedCase.shared_infrastructure.shared_ips?.length || 0}
                    </strong>
                    {selectedCase.shared_infrastructure.shared_ips && selectedCase.shared_infrastructure.shared_ips.length > 0 && (
                      <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#334155' }}>
                        {selectedCase.shared_infrastructure.shared_ips.join(', ')}
                      </div>
                    )}
                  </div>
                  <div>
                    <span style={{ color: '#64748b', display: 'block' }}>Shared Attachment Hashes:</span>
                    <strong style={{ color: '#1e293b' }}>
                      {selectedCase.shared_infrastructure.shared_attachment_hashes?.length || 0}
                    </strong>
                  </div>
                  <div>
                    <span style={{ color: '#64748b', display: 'block' }}>Shared Defanged URLs:</span>
                    <strong style={{ color: '#1e293b' }}>
                      {selectedCase.shared_infrastructure.shared_url_hosts?.length || 0}
                    </strong>
                  </div>
                </div>
              </div>
            )}

            {/* Linked Investigations */}
            <div style={{ marginBottom: '20px' }}>
              <h3 style={{ margin: '0 0 8px 0', fontSize: '14px', fontWeight: 600, color: '#1e293b' }}>
                Linked Investigations ({selectedCase.investigations?.length || 0})
              </h3>

              {/* Attach ID form */}
              <form
                onSubmit={handleAttachInvestigation}
                style={{ display: 'flex', gap: '8px', marginBottom: '10px' }}
              >
                <input
                  type="text"
                  placeholder="Attach Investigation ID..."
                  value={attachInvId}
                  onChange={(e) => setAttachInvId(e.target.value)}
                  style={{
                    flex: 1,
                    padding: '6px 10px',
                    fontSize: '12px',
                    borderRadius: '4px',
                    border: '1px solid #cbd5e1',
                  }}
                />
                <button
                  type="submit"
                  disabled={attachingInv || !attachInvId.trim()}
                  style={{
                    padding: '6px 12px',
                    fontSize: '12px',
                    backgroundColor: '#f1f5f9',
                    border: '1px solid #cbd5e1',
                    borderRadius: '4px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                >
                  <LinkIcon size={13} />
                  Attach
                </button>
              </form>

              {selectedCase.investigations && selectedCase.investigations.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {selectedCase.investigations.map((inv) => (
                    <div
                      key={inv.investigation_id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        padding: '8px 12px',
                        backgroundColor: '#f8fafc',
                        borderRadius: '4px',
                        fontSize: '13px',
                      }}
                    >
                      <button
                        type="button"
                        onClick={() => navigate(`/investigations/${inv.investigation_id}`)}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: '#2563eb',
                          fontFamily: 'monospace',
                          cursor: 'pointer',
                          padding: 0,
                          textAlign: 'left',
                        }}
                      >
                        {inv.investigation_id}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDetachInvestigation(inv.investigation_id)}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: '#dc2626',
                          cursor: 'pointer',
                          padding: '2px',
                        }}
                        title="Detach investigation"
                      >
                        <Unlink size={14} />
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <p style={{ margin: 0, fontSize: '13px', color: '#94a3b8' }}>
                  No investigations linked to this case yet.
                </p>
              )}
            </div>

            {/* Analyst Notes (Append-only) */}
            <div>
              <h3
                style={{
                  margin: '0 0 8px 0',
                  fontSize: '14px',
                  fontWeight: 600,
                  color: '#1e293b',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <MessageSquare size={16} color="#475569" />
                Analyst Notes (Append-Only Audit Record)
              </h3>

              <div
                style={{
                  maxHeight: '180px',
                  overflowY: 'auto',
                  border: '1px solid #e2e8f0',
                  borderRadius: '6px',
                  padding: '10px',
                  backgroundColor: '#f8fafc',
                  marginBottom: '10px',
                }}
              >
                {selectedCase.notes && selectedCase.notes.length > 0 ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {selectedCase.notes.map((note, idx) => (
                      <div
                        key={note.id || idx}
                        style={{
                          backgroundColor: '#ffffff',
                          padding: '8px 10px',
                          borderRadius: '4px',
                          border: '1px solid #e2e8f0',
                        }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            fontSize: '11px',
                            color: '#64748b',
                            marginBottom: '2px',
                          }}
                        >
                          <strong style={{ color: '#334155' }}>{note.analyst_id}</strong>
                          <span>{new Date(note.created_at_utc).toLocaleString()}</span>
                        </div>
                        <div style={{ fontSize: '13px', color: '#1e293b', whiteSpace: 'pre-wrap' }}>
                          {note.note_text}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p style={{ margin: 0, fontSize: '13px', color: '#94a3b8' }}>
                    No notes recorded yet.
                  </p>
                )}
              </div>

              {/* Add Note form */}
              <form onSubmit={handleAddNote}>
                <div style={{ display: 'flex', gap: '8px', marginBottom: '6px' }}>
                  <input
                    type="text"
                    placeholder="Analyst ID"
                    value={noteAuthor}
                    onChange={(e) => setNoteAuthor(e.target.value)}
                    style={{
                      width: '120px',
                      padding: '4px 8px',
                      fontSize: '12px',
                      borderRadius: '4px',
                      border: '1px solid #cbd5e1',
                    }}
                  />
                  <input
                    type="text"
                    placeholder="Record an append-only analyst observation..."
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                    style={{
                      flex: 1,
                      padding: '4px 8px',
                      fontSize: '12px',
                      borderRadius: '4px',
                      border: '1px solid #cbd5e1',
                    }}
                  />
                  <button
                    type="submit"
                    disabled={submittingNote || !noteContent.trim()}
                    style={{
                      padding: '4px 12px',
                      fontSize: '12px',
                      backgroundColor: '#2563eb',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '4px',
                      cursor: 'pointer',
                      fontWeight: 600,
                    }}
                  >
                    {submittingNote ? 'Saving...' : 'Add Note'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
      </div>

      {/* New Case Modal */}
      {showNewModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.5)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
          }}
        >
          <div
            style={{
              backgroundColor: '#ffffff',
              borderRadius: '8px',
              padding: '24px',
              width: '100%',
              maxWidth: '480px',
              boxShadow: '0 10px 25px rgba(0, 0, 0, 0.15)',
            }}
          >
            <h2 style={{ margin: '0 0 16px 0', fontSize: '18px', fontWeight: 600 }}>Create New Case</h2>
            <form onSubmit={handleCreateCase}>
              <div style={{ marginBottom: '14px' }}>
                <label
                  style={{
                    display: 'block',
                    fontSize: '13px',
                    fontWeight: 500,
                    marginBottom: '6px',
                    color: '#334155',
                  }}
                >
                  Case Title *
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g., Executive Impersonation Campaign - Q4"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    boxSizing: 'border-box',
                    fontSize: '14px',
                  }}
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label
                  style={{
                    display: 'block',
                    fontSize: '13px',
                    fontWeight: 500,
                    marginBottom: '6px',
                    color: '#334155',
                  }}
                >
                  Suggested Campaign (Optional)
                </label>
                <input
                  type="text"
                  placeholder="e.g., CAMP-PHISH-FINANCE"
                  value={newCampaign}
                  onChange={(e) => setNewCampaign(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    boxSizing: 'border-box',
                    fontSize: '14px',
                  }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button
                  type="button"
                  onClick={() => setShowNewModal(false)}
                  style={{
                    padding: '8px 16px',
                    backgroundColor: '#f1f5f9',
                    border: 'none',
                    borderRadius: '6px',
                    fontSize: '13px',
                    fontWeight: 500,
                    cursor: 'pointer',
                    color: '#475569',
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creatingCase || !newTitle.trim()}
                  style={{
                    padding: '8px 16px',
                    backgroundColor: '#2563eb',
                    border: 'none',
                    borderRadius: '6px',
                    fontSize: '13px',
                    fontWeight: 500,
                    cursor: 'pointer',
                    color: '#ffffff',
                  }}
                >
                  {creatingCase ? 'Creating...' : 'Create Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
