import React, { useState, useRef, useMemo } from 'react';
import {
  Upload,
  Search,
  Filter,
  RefreshCw,
  FileCode,
  AlertCircle,
  Eye,
  FileCheck,
  X,
  Copy,
  Check,
} from 'lucide-react';
import { SeverityBadge } from '../components/Badge';
import { SecurityEvent } from '../security/security-types';

interface LogAnalyzerProps {
  events: SecurityEvent[];
  filename: string;
  isDemoData: boolean;
  onUploadFile: (file: File) => void;
  onLoadDemo: () => void;
  uploadError?: string | null;
  onClearError?: () => void;
  selectedEventForModal?: SecurityEvent | null;
  onCloseModal?: () => void;
}

export const LogAnalyzer: React.FC<LogAnalyzerProps> = ({
  events,
  filename,
  isDemoData,
  onUploadFile,
  onLoadDemo,
  uploadError,
  onClearError,
  selectedEventForModal,
  onCloseModal,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize] = useState(15);
  const [inspectEvent, setInspectEvent] = useState<SecurityEvent | null>(null);
  const [copied, setCopied] = useState(false);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Sync external selectedEventForModal if passed
  const activeInspectEvent = selectedEventForModal || inspectEvent;

  // Filter events
  const filteredEvents = useMemo(() => {
    return events.filter((evt) => {
      if (categoryFilter !== 'ALL' && evt.category !== categoryFilter) {
        return false;
      }
      if (severityFilter !== 'ALL' && evt.severity !== severityFilter) {
        return false;
      }
      if (searchTerm.trim()) {
        const query = searchTerm.toLowerCase();
        const matchesId = (evt.id || '').toLowerCase().includes(query);
        const matchesUser = (evt.username || '').toLowerCase().includes(query);
        const matchesIp = (evt.sourceIp || '').includes(query) || (evt.destinationIp && evt.destinationIp.includes(query));
        const matchesHost = (evt.hostname || '').toLowerCase().includes(query);
        const matchesType = (evt.eventType || '').toLowerCase().includes(query);
        const matchesRaw = evt.rawMessage?.toLowerCase().includes(query);
        return matchesId || matchesUser || matchesIp || matchesHost || matchesType || matchesRaw;
      }
      return true;
    });
  }, [events, searchTerm, categoryFilter, severityFilter]);

  // Pagination
  const totalPages = Math.ceil(filteredEvents.length / pageSize) || 1;
  const paginatedEvents = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredEvents.slice(start, start + pageSize);
  }, [filteredEvents, currentPage, pageSize]);

  // Drag and drop handlers
  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      onUploadFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      onUploadFile(e.target.files[0]);
    }
  };

  const handleCopyJson = (obj: any) => {
    navigator.clipboard.writeText(JSON.stringify(obj, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between pb-2 border-b border-zinc-800 gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <FileCode className="w-5 h-5 text-zinc-300" />
            TELEMETRY & LOG ANALYZER
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Ingest structured JSON / CSV events, filter anomalies, and audit log payloads
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={onLoadDemo}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium text-amber-300 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Load Demo Attack Dataset</span>
          </button>
        </div>
      </div>

      {/* Upload Box / Error Alert */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Drag and Drop Box */}
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`md:col-span-2 border-2 border-dashed rounded-md p-6 flex flex-col items-center justify-center text-center cursor-pointer transition ${
            isDragging
              ? 'border-zinc-400 bg-zinc-900/40'
              : 'border-zinc-800 hover:border-zinc-700 bg-[#09090b]/80'
          }`}
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileInputChange}
            accept=".json,.csv,.txt"
            className="hidden"
          />
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-zinc-900 text-zinc-200 mb-2 border border-zinc-800">
            <Upload className="h-5 w-5" />
          </div>
          <p className="text-xs font-mono font-semibold text-zinc-200">
            Drag & drop raw security logs here, or <span className="text-white underline underline-offset-2">browse</span>
          </p>
          <p className="text-[11px] font-mono text-zinc-400 mt-1">
            Accepts JSON arrays, newline-delimited JSON (NDJSON), or CSV with security headers
          </p>
        </div>

        {/* Current Active Dataset Summary Card */}
        <div className="border border-zinc-800 rounded-md p-4 bg-[#09090b] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono text-zinc-400 uppercase">ACTIVE INGESTION</span>
              <FileCheck className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="mt-2">
              <div className="text-sm font-bold font-mono text-zinc-100 truncate">{filename}</div>
              <div className="flex items-center gap-2 mt-1">
                <span
                  className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                    isDemoData
                      ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                      : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                  }`}
                >
                  {isDemoData ? 'DEMO ENVIRONMENT' : 'PROD UPLOAD'}
                </span>
                <span className="text-xs font-mono text-zinc-400">{events.length} parsed events</span>
              </div>
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-zinc-800/80 flex items-center justify-between text-[11px] font-mono text-zinc-400">
            <span>Parse Engine:</span>
            <span className="text-zinc-200 font-semibold">Deterministic V1</span>
          </div>
        </div>
      </div>

      {/* Upload Error Display */}
      {uploadError && (
        <div className="rounded-md border border-red-500/40 bg-red-950/20 p-3 flex items-start justify-between gap-3 text-xs font-mono text-red-300">
          <div className="flex items-start gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-bold">File Ingestion Error:</span> {uploadError}
            </div>
          </div>
          {onClearError && (
            <button onClick={onClearError} className="text-zinc-400 hover:text-zinc-200">
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      )}

      {/* Search & Filter Toolbar */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
        {/* Search Input */}
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-zinc-400" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => {
              setSearchTerm(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Search by User, IP, Hostname, Event Type or Raw Message..."
            className="w-full bg-black border border-zinc-800 rounded pl-9 pr-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-500"
          />
          {searchTerm && (
            <button
              onClick={() => setSearchTerm('')}
              className="absolute right-3 top-2.5 text-zinc-400 hover:text-zinc-200"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Filter dropdowns */}
        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-xs font-mono text-zinc-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Category:</span>
          </div>
          <select
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-black border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-500"
          >
            <option value="ALL">All Categories</option>
            <option value="AUTHENTICATION">Authentication</option>
            <option value="PROCESS_EXECUTION">Process Execution</option>
            <option value="NETWORK_TRAFFIC">Network Traffic</option>
            <option value="PRIVILEGE_USE">Privilege Use</option>
            <option value="FILE_INTEGRITY">File Integrity</option>
            <option value="CLOUD_AUDIT">Cloud Audit</option>
          </select>

          <div className="flex items-center gap-1.5 text-xs font-mono text-zinc-400 ml-2">
            <span>Severity:</span>
          </div>
          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-black border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFORMATIONAL">Informational</option>
          </select>
        </div>
      </div>

      {/* Events Table */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-zinc-800 bg-black text-zinc-400">
                <th className="py-2.5 px-3">Event ID</th>
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">User</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Host</th>
                <th className="py-2.5 px-3 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-850 divide-zinc-800/60">
              {paginatedEvents.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-zinc-500">
                    No security events found matching the selected filters.
                  </td>
                </tr>
              ) : (
                paginatedEvents.map((evt, evtIndex) => (
                  <tr
                    key={`${evt.id}-${evtIndex}`}
                    className="hover:bg-zinc-900/60 transition group"
                  >
                    <td className="py-2.5 px-3 font-bold text-zinc-100">{evt.id}</td>
                    <td className="py-2.5 px-3 text-zinc-400 whitespace-nowrap">
                      {evt.timestamp.replace('T', ' ').replace('Z', '')}
                    </td>
                    <td className="py-2.5 px-3">
                      <SeverityBadge severity={evt.severity} />
                    </td>
                    <td className="py-2.5 px-3 text-zinc-300">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-800">
                        {evt.category}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-zinc-100 font-semibold">
                      {evt.eventType}
                    </td>
                    <td className="py-2.5 px-3 text-zinc-300">{evt.username}</td>
                    <td className="py-2.5 px-3 text-zinc-400">{evt.sourceIp}</td>
                    <td className="py-2.5 px-3 text-zinc-400">{evt.hostname}</td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() => setInspectEvent(evt)}
                        className="px-2 py-1 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-200 hover:text-white border border-zinc-750 border-zinc-800 transition inline-flex items-center gap-1 text-[11px]"
                      >
                        <Eye className="w-3 h-3 text-zinc-300" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Toolbar */}
        <div className="p-3 border-t border-zinc-800 bg-black flex flex-col sm:flex-row items-center justify-between gap-3 text-xs font-mono text-zinc-400">
          <div>
            Showing{' '}
            <span className="font-semibold text-zinc-200">
              {filteredEvents.length === 0 ? 0 : (currentPage - 1) * pageSize + 1}
            </span>{' '}
            to{' '}
            <span className="font-semibold text-zinc-200">
              {Math.min(currentPage * pageSize, filteredEvents.length)}
            </span>{' '}
            of <span className="font-semibold text-zinc-200">{filteredEvents.length}</span> events
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              disabled={currentPage === 1}
              className="px-2.5 py-1 rounded bg-zinc-900 text-zinc-300 border border-zinc-800 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-zinc-800"
            >
              Prev
            </button>
            <span>
              Page {currentPage} of {totalPages}
            </span>
            <button
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              disabled={currentPage === totalPages}
              className="px-2.5 py-1 rounded bg-zinc-900 text-zinc-300 border border-zinc-800 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-zinc-800"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {/* Inspect Event Modal / Drawer */}
      {activeInspectEvent && (
        <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#09090b] border border-zinc-800 rounded-lg max-w-2xl w-full max-h-[85vh] flex flex-col shadow-2xl">
            {/* Modal Header */}
            <div className="p-4 border-b border-zinc-800 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <span className="text-base font-bold font-mono text-zinc-100">
                  {activeInspectEvent.id}
                </span>
                <SeverityBadge severity={activeInspectEvent.severity} />
                <span className="text-xs font-mono text-zinc-400">
                  {activeInspectEvent.eventType}
                </span>
              </div>
              <button
                onClick={() => {
                  setInspectEvent(null);
                  if (onCloseModal) onCloseModal();
                }}
                className="text-zinc-400 hover:text-zinc-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-4 overflow-y-auto space-y-4 font-mono text-xs">
              {/* Core attributes */}
              <div className="grid grid-cols-2 gap-3 p-3 rounded bg-black border border-zinc-800">
                <div>
                  <span className="text-zinc-500">Timestamp:</span>
                  <div className="text-zinc-200 font-semibold">{activeInspectEvent.timestamp}</div>
                </div>
                <div>
                  <span className="text-zinc-500">Category:</span>
                  <div className="text-zinc-200 font-semibold">{activeInspectEvent.category}</div>
                </div>
                <div>
                  <span className="text-zinc-500">User Principal:</span>
                  <div className="text-zinc-200 font-semibold">{activeInspectEvent.username}</div>
                </div>
                <div>
                  <span className="text-zinc-500">Host / Asset:</span>
                  <div className="text-zinc-200 font-semibold">{activeInspectEvent.hostname}</div>
                </div>
                <div>
                  <span className="text-zinc-500">Source IP:</span>
                  <div className="text-zinc-200 font-semibold">{activeInspectEvent.sourceIp}</div>
                </div>
                <div>
                  <span className="text-zinc-500">Destination IP:</span>
                  <div className="text-zinc-200 font-semibold">
                    {activeInspectEvent.destinationIp || 'N/A (Local / Internal)'}
                  </div>
                </div>
              </div>

              {/* Raw Message */}
              {activeInspectEvent.rawMessage && (
                <div>
                  <span className="text-zinc-400 font-semibold block mb-1">Raw Log Message:</span>
                  <div className="p-2.5 rounded bg-black border border-zinc-800 text-zinc-300 break-words">
                    {activeInspectEvent.rawMessage}
                  </div>
                </div>
              )}

              {/* Full JSON Payload */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-zinc-400 font-semibold">Normalized Event Payload (JSON):</span>
                  <button
                    onClick={() => handleCopyJson(activeInspectEvent)}
                    className="flex items-center gap-1 text-[11px] text-zinc-300 hover:text-white"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'Copy Payload'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded bg-black border border-zinc-800/90 text-emerald-400 text-[11px] overflow-x-auto max-h-56">
                  {JSON.stringify(activeInspectEvent, null, 2)}
                </pre>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="p-3 border-t border-zinc-800 bg-black flex justify-end">
              <button
                onClick={() => {
                  setInspectEvent(null);
                  if (onCloseModal) onCloseModal();
                }}
                className="px-4 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-200 text-xs font-mono"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
