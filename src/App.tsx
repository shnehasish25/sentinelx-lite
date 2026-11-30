import { useState, useEffect, useMemo } from 'react';
import { Sidebar, NavigationTab } from './components/Sidebar';
import { Header } from './components/Header';
import { Overview } from './pages/Overview';
import { LogAnalyzer } from './pages/LogAnalyzer';
import { AlertCenter } from './pages/AlertCenter';
import { Investigations } from './pages/Investigations';
import { ThreatMap } from './pages/ThreatMap';
import { ResponseCenter } from './pages/ResponseCenter';

import demoEventsJson from './data/demo-events.json';
import {
  SecurityEvent,
  SecurityEngineResult,
  IncidentStatus,
  AnalystDecision,
} from './security/security-types';
import {
  analyzeSecurityEvents,
  parseLogDataset,
} from './security/security-engine';

export function App() {
  const getInitialTab = (): NavigationTab => {
    const hash = window.location.hash.replace('#', '') as NavigationTab;
    const validTabs: NavigationTab[] = ['overview', 'logs', 'alerts', 'investigations', 'threat-map', 'response'];
    return validTabs.includes(hash) ? hash : 'overview';
  };

  const [activeTab, setActiveTabState] = useState<NavigationTab>(getInitialTab);

  const setActiveTab = (tab: NavigationTab) => {
    window.location.hash = tab;
    setActiveTabState(tab);
  };

  useEffect(() => {
    const handleHashChange = () => {
      const hash = window.location.hash.replace('#', '') as NavigationTab;
      const validTabs: NavigationTab[] = ['overview', 'logs', 'alerts', 'investigations', 'threat-map', 'response'];
      if (validTabs.includes(hash)) {
        setActiveTabState(hash);
      }
    };
    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, []);

  const [rawEvents, setRawEvents] = useState<SecurityEvent[]>(() => demoEventsJson as SecurityEvent[]);
  const [datasetName, setDatasetName] = useState<string>('demo-events.json');
  const [isDemoData, setIsDemoData] = useState<boolean>(true);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState<boolean>(false);

  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [selectedEventForModal, setSelectedEventForModal] = useState<SecurityEvent | null>(null);

  // Engine evaluation results (derived from current raw events)
  const initialEngineResult = useMemo(() => {
    return analyzeSecurityEvents(rawEvents);
  }, [rawEvents]);

  // Maintain local mutable incident state for analyst decisions (TP, FP, Escalate, Resolve)
  const [engineResult, setEngineResult] = useState<SecurityEngineResult>(initialEngineResult);

  // Update engineResult whenever rawEvents change
  useEffect(() => {
    const res = analyzeSecurityEvents(rawEvents);
    setEngineResult(res);
    if (res.incidents.length > 0) {
      setSelectedIncidentId(res.incidents[0].id);
    } else {
      setSelectedIncidentId(null);
    }
  }, [rawEvents]);

  // Load Demo Dataset
  const handleLoadDemo = () => {
    setRawEvents(demoEventsJson as SecurityEvent[]);
    setDatasetName('demo-events.json');
    setIsDemoData(true);
    setUploadError(null);
  };

  // Upload custom file handler (supporting JSON and CSV)
  const handleUploadFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const text = e.target?.result as string;
        const { events, errors } = parseLogDataset(text, file.name);

        if (errors && errors.length > 0 && events.length === 0) {
          setUploadError(errors.join(' '));
          return;
        }

        if (events.length === 0) {
          setUploadError('Uploaded file parsed 0 valid security event records.');
          return;
        }

        setRawEvents(events);
        setDatasetName(file.name);
        setIsDemoData(false);
        setUploadError(errors && errors.length > 0 ? `Warnings: ${errors.join('; ')}` : null);
        setActiveTab('logs');
      } catch (err: any) {
        setUploadError(`Failed to parse file: ${err.message || 'Unknown format'}`);
      }
    };
    reader.onerror = () => {
      setUploadError('Failed to read file from disk.');
    };
    reader.readAsText(file);
  };

  // Update Incident Status upon analyst decision (Mark True Positive, False Positive, Escalate, Resolve, Needs More Investigation)
  const handleUpdateIncidentStatus = (
    incidentId: string,
    status: IncidentStatus,
    decision: AnalystDecision,
    reason?: string
  ) => {
    setEngineResult((prev) => {
      // Find related alert IDs for this incident
      const targetInc = prev.incidents.find((i) => i.id === incidentId);
      const relatedAlertIds = new Set(targetInc?.alerts.map((a) => a.id) || []);

      const updatedIncidents = prev.incidents.map((inc) => {
        if (inc.id === incidentId) {
          return {
            ...inc,
            status,
            updatedAt: new Date().toISOString(),
            analystNotes: reason || inc.analystNotes,
            analystClassification: {
              decision,
              reason,
              decidedAt: new Date().toISOString(),
              analystId: 'SEC_ANALYST_01',
            },
          };
        }
        return inc;
      });

      // Synchronize correlated alerts' statuses
      const updatedAlerts = prev.alerts.map((alert) => {
        if (relatedAlertIds.has(alert.id)) {
          let alertStatus: 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE' = 'INVESTIGATING';
          if (status === 'RESOLVED') alertStatus = 'RESOLVED';
          else if (status === 'FALSE_POSITIVE') alertStatus = 'FALSE_POSITIVE';
          else if (status === 'NEW') alertStatus = 'NEW';
          return {
            ...alert,
            status: alertStatus,
          };
        }
        return alert;
      });

      // Recalculate statistics
      const resolvedCount = updatedIncidents.filter((i) => i.status === 'RESOLVED').length;
      const criticalCount = updatedIncidents.filter((i) => i.severity === 'CRITICAL' && i.status !== 'RESOLVED').length;
      const activeAlertsCount = updatedAlerts.filter((a) => a.status !== 'RESOLVED' && a.status !== 'FALSE_POSITIVE').length;

      return {
        ...prev,
        alerts: updatedAlerts,
        incidents: updatedIncidents,
        statistics: {
          ...prev.statistics,
          suspiciousAlerts: activeAlertsCount,
          resolvedIncidents: resolvedCount,
          criticalIncidents: criticalCount,
        },
      };
    });
  };

  const handleSelectIncidentAndNavigate = (incidentId: string) => {
    setSelectedIncidentId(incidentId);
    setActiveTab('investigations');
  };

  const handleInspectEventAndNavigate = (event: SecurityEvent) => {
    setSelectedEventForModal(event);
    setActiveTab('logs');
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-black text-zinc-100 font-sans">
      {/* Sidebar with responsive mobile drawer */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={(tab) => {
          setActiveTab(tab);
          setIsMobileMenuOpen(false);
        }}
        alertCount={engineResult.alerts.filter((a) => a.status !== 'RESOLVED').length}
        incidentCount={engineResult.incidents.filter((i) => i.status !== 'RESOLVED').length}
        isOpenMobile={isMobileMenuOpen}
        onCloseMobile={() => setIsMobileMenuOpen(false)}
      />

      {/* Main Content Area */}
      <div className="flex flex-col flex-1 h-full min-w-0 overflow-hidden">
        {/* Top Header */}
        <Header
          datasetName={datasetName}
          isDemoData={isDemoData}
          eventCount={engineResult.events.length}
          criticalIncidentCount={engineResult.statistics.criticalIncidents}
          onLoadDemo={handleLoadDemo}
          onOpenUpload={() => setActiveTab('logs')}
          onToggleMobileMenu={() => setIsMobileMenuOpen((prev) => !prev)}
        />

        {/* Page Views Router */}
        <main className="flex-1 overflow-y-auto">
          {activeTab === 'overview' && (
            <Overview
              engineResult={engineResult}
              onNavigate={setActiveTab}
              onSelectIncident={handleSelectIncidentAndNavigate}
              onSelectEvent={handleInspectEventAndNavigate}
            />
          )}

          {activeTab === 'logs' && (
            <LogAnalyzer
              events={engineResult.events}
              filename={datasetName}
              isDemoData={isDemoData}
              onUploadFile={handleUploadFile}
              onLoadDemo={handleLoadDemo}
              uploadError={uploadError}
              onClearError={() => setUploadError(null)}
              selectedEventForModal={selectedEventForModal}
              onCloseModal={() => setSelectedEventForModal(null)}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertCenter
              alerts={engineResult.alerts}
              incidents={engineResult.incidents}
              onInvestigateIncident={handleSelectIncidentAndNavigate}
            />
          )}

          {activeTab === 'investigations' && (
            <Investigations
              incidents={engineResult.incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              onNavigate={setActiveTab}
              onInspectEvent={handleInspectEventAndNavigate}
              onUpdateIncidentStatus={handleUpdateIncidentStatus}
              rawEvents={engineResult.events}
            />
          )}

          {activeTab === 'threat-map' && (
            <ThreatMap
              incidents={engineResult.incidents}
              events={engineResult.events}
              onSelectIncident={handleSelectIncidentAndNavigate}
              onInspectEvent={handleInspectEventAndNavigate}
            />
          )}

          {activeTab === 'response' && (
            <ResponseCenter
              incidents={engineResult.incidents}
              selectedIncidentId={selectedIncidentId}
              onUpdateIncidentStatus={handleUpdateIncidentStatus}
              onSelectIncident={setSelectedIncidentId}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
