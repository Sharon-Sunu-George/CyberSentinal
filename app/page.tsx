"use client"

import type { CSSProperties } from "react"
import { SidebarProvider } from "@/components/ui/sidebar"
import { AppStateProvider, useAppState } from "@/components/app/app-state"
import { Sidebar } from "@/components/app/sidebar"
import { Topbar } from "@/components/app/topbar"
import { LandingView } from "@/components/views/landing-view"
import { RiskAssessmentView } from "@/components/views/risk-assessment-view"
import { OverviewView } from "@/components/views/overview-view"
import { ExplorerView } from "@/components/views/explorer-view"
import { AnalystView } from "@/components/views/analyst-view"
import { InvestmentsView } from "@/components/views/investments-view"
import { GapsView } from "@/components/views/gaps-view"
import { ActivityView } from "@/components/views/activity-view"
import { ReportUploadView } from "@/components/views/report-upload-view"
import { ReportAnalysisView } from "@/components/views/report-analysis-view"
import { AgentSimulationView } from "@/components/views/agent-simulation-view"
import { SettingsView } from "@/components/views/settings-view"
import { DashboardView } from "@/components/views/dashboard-view"
import { NewAssessmentView } from "@/components/views/new-assessment-view"
import { AssessmentReportView } from "@/components/views/assessment-report-view"
import { RemediationCenterView } from "@/components/views/remediation-center-view"
import { AssessmentHistoryView } from "@/components/views/assessment-history-view"

function DashboardContent() {
  const { view } = useAppState()

  // Minimal entry layout: render without sidebar or topbar
  if (
    view === "landing" ||
    view === "risk-assessment" ||
    view === "report-upload" ||
    view === "report-analysis" ||
    view === "agent-simulation" ||
    view === "assessment-report" ||
    view === "remediation-center"
  ) {
    return (
      <main className="min-h-svh w-full bg-background text-foreground">
        {view === "landing" && <LandingView />}
        {view === "risk-assessment" && <RiskAssessmentView />}
        {view === "report-upload" && <ReportUploadView />}
        {view === "report-analysis" && <ReportAnalysisView />}
        {view === "agent-simulation" && <AgentSimulationView />}
        {view === "assessment-report" && (
          <div className="p-4 lg:p-6">
            <AssessmentReportView />
          </div>
        )}
        {view === "remediation-center" && (
          <div className="p-4 lg:p-6">
            <RemediationCenterView />
          </div>
        )}
      </main>
    )
  }

  // Main application layout: Capitalio-powered SidebarProvider + Topbar + Workspace
  return (
    <SidebarProvider
      defaultOpen
      className="capitalio-dashboard min-h-svh bg-background text-foreground"
      style={{ "--sidebar-width": "16.75rem" } as CSSProperties}
    >
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col bg-background">
        <Topbar />
        <main className="flex-1 p-4 lg:p-6">
          {view === "dashboard" && <DashboardView />}
          {view === "new-assessment" && <NewAssessmentView />}
          {view === "assessment-history" && <AssessmentHistoryView />}
          {view === "overview" && <OverviewView />}
          {view === "explorer" && <ExplorerView />}
          {view === "analyst" && <AnalystView />}
          {view === "investments" && <InvestmentsView />}
          {view === "gaps" && <GapsView />}
          {view === "activity" && <ActivityView />}
          {view === "settings" && <SettingsView />}
        </main>
      </div>
    </SidebarProvider>
  )
}

export default function Home() {
  return (
    <AppStateProvider>
      <DashboardContent />
    </AppStateProvider>
  )
}
//https://v0.app/chat/iFBZ1tSbucK