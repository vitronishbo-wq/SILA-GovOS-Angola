import { apiClient } from '../api/client';
import type { AuditEvent } from '../types/sinse';

export const auditService = {
  async fetchEvents(
    limit = 100,
    scope: 'operational' | 'admin' = 'operational',
    offset = 0,
  ): Promise<{
    events: AuditEvent[];
    total: number;
    scope?: 'operational' | 'admin';
    limit?: number;
    offset?: number;
  }> {
    return apiClient.getAuditEvents(limit, { scope, offset });
  },

  formatTimestamp(iso: string): string {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso;
    return date.toLocaleString('pt-AO', {
      hour12: false,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  },
};
