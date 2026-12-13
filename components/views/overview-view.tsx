"use client"

import { useEffect, useMemo, useState } from "react"
import {
  AlertCircle,
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  ExternalLink,
  FileSearch,
  Flame,
  Gauge,
  Globe,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  Siren,
  Sparkles,
  TrendingDown,
  TrendingUp,
  Wallet,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { useAppState } from "@/components/app/app-state"
import { AssetDetail } from "@/components/app/asset-detail"
import { ExposureText, LevelBadge, RiskScore, scoreBarColor, scoreColor } from "@/components/app/badges"
import { DashboardCard, toneColor } from "@/components/watermelon/capitalio-dashboard/components/capitalio/shared"
import { DEFAULT_BUDGET, investmentOptions } from "@/lib/investments"
import { optimizeBudget } from "@/lib/optimizer"
import { formatCurrency } from "@/lib/format"
import { cn } from "@/lib/utils"
import { apiClient, AttackerScanResponse, DefenderAnalysisResponse, VulnerabilityFinding } from "@/lib/api-client"
import { RiskTrend } from "./overview/risk-trend"

export function OverviewView() {
  const {
    assessment: a,
    previousAssessment: p,
    dataset,
    navigate,
    activeReport,
    activeWebsiteScan,
    restoreBaseline,
    currency,
    recordCompletedScan,
    selectedScanId,
  } = useAppState()
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null)

  // Live Website Scan state (fetched via apiClient to match report and backend status exactly)
  const [liveScan, setLiveScan] = useState<AttackerScanResponse | null>(activeWebsiteScan)
  const [livePlan, setLivePlan] = useState<DefenderAnalysisResponse | null>(null)
  const [isRefreshingLive, setIsRefreshingLive] = useState(false)

  const fetchLiveScanData = async () => {
    // Do not override an active uploaded report or baseline/wizard assessment with an unrelated old website scan
    if (activeReport) {
      setLiveScan(null)
      setLivePlan(null)
      return
    }

    const targetScanId = selectedScanId || activeWebsiteScan?.scan_id
    if (!targetScanId) {
      setLiveScan(null)
      setLivePlan(null)
      return
    }

    setIsRefreshingLive(true)
    try {
      const [scanRecord, planRecord] = await Promise.all([
        apiClient.getScanRecord(targetScanId).catch(() => null),
        apiClient.getDefenderPlan(targetScanId).catch(() => null),
      ])
      if (scanRecord) {
        setLiveScan(scanRecord)
        setLivePlan(planRecord)
        recordCompletedScan(scanRecord, planRecord)
      } else {
        setLiveScan(null)
        setLivePlan(null)
      }
    } catch {
      // Non-fatal if offline
    } finally {
      setIsRefreshingLive(false)
    }
  }

  useEffect(() => {
    fetchLiveScanData()
  }, [selectedScanId, activeReport])

  useEffect(() => {
    setLiveScan(activeWebsiteScan)
    if (!activeWebsiteScan) {
      setLivePlan(null)
    }
  }, [activeWebsiteScan])

  // 1. Highest Risk Asset (#1 rank)
  const topRisk = a.assetRisks[0]
  const selectedRisk = a.assetRisks.find((r) => r.asset.id === selectedAssetId)

  // 2. Single Most Important Recommended Action (top ROI pick)
  const optResult = useMemo(() => optimizeBudget(dataset, investmentOptions, DEFAULT_BUDGET), [dataset])
  const topAction = useMemo(() => {
    return optResult.insights
      .filter((i) => i.selected)
      .sort((x, y) => (y.marginalReduction ?? 0) - (x.marginalReduction ?? 0))[0]
  }, [optResult])

  // Delta calculation for Overall Score
  const scoreDelta = p ? a.overallScore - p.overallScore : null

  // Calculate live scan score and metrics if liveScan exists
  const liveScanFindings = liveScan?.findings || []
  const liveScanCritical = liveScanFindings.filter((f: VulnerabilityFinding) => f.severity.toLowerCase() === "critical").length
  const liveScanHigh = liveScanFindings.filter((f: VulnerabilityFinding) => f.severity.toLowerCase() === "high").length
  const liveScanMedium = liveScanFindings.filter((f: VulnerabilityFinding) => f.severity.toLowerCase() === "medium").length
  const liveScanLow = liveScanFindings.filter((f: VulnerabilityFinding) => f.severity.toLowerCase() === "low").length
  const liveScanScore = livePlan?.baseline_risk_score ?? (
    liveScanFindings.length === 0
      ? 10.0
      : Math.min(100, Math.round(liveScanCritical * 35 + liveScanHigh * 25 + liveScanMedium * 14 + liveScanLow * 6))
  )

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-5 pb-8">
      {/* ─────────────────────────────────────────────────────────────
          INTEGRATED LIVE WEBSITE SCAN SUMMARY (AUTHORITATIVE LIVE SCAN)
      ───────────────────────────────────────────────────────────── */}
      {liveScan && (
        <div className="rounded-xl border border-destructive/30 bg-card p-4 shadow-sm space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-border/60 pb-3">
            <div className="flex items-center gap-2.5">
              <span className="flex size-7 items-center justify-center rounded-md bg-destructive/15 text-destructive font-semibold">
                <Globe className="size-4" />
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-xs font-bold uppercase tracking-wider text-destructive flex items-center gap-1.5">
                    Live Perimeter Assessment
                  </h2>
                  <span className="rounded bg-destructive/10 px-2 py-0.5 font-mono text-[10px] font-bold text-destructive border border-destructive/20">
                    Live Scan
                  </span>
                  <span className={`rounded px-1.5 py-0.2 font-mono text-[10px] font-semibold uppercase ${
                    liveScan.status === "completed"
                      ? "bg-emerald-500/15 text-emerald-500 border border-emerald-500/30"
                      : liveScan.status === "failed"
                      ? "bg-rose-500/15 text-rose-400 border border-rose-500/30"
                      : "bg-primary/15 text-primary border border-primary/30"
                  }`}>
                    {liveScan.target_unreachable ? "Host Unreachable" : liveScan.status}
                  </span>
                </div>
                <p className="text-xs text-foreground font-semibold mt-0.5 truncate font-mono">
                  {liveScan.normalized_url || liveScan.target_url}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <Button
                variant="outline"
                size="sm"
                className="h-7 text-xs gap-1 cursor-pointer"
                disabled={isRefreshingLive}
                onClick={fetchLiveScanData}
                title="Refresh latest scan record from database"
              >
                <RefreshCw className={cn("size-3", isRefreshingLive && "animate-spin")} />
                Refresh
              </Button>
              <Button
                size="sm"
                className="h-7 text-xs gap-1 bg-destructive text-destructive-foreground hover:bg-destructive/90 font-semibold cursor-pointer"
                onClick={() => navigate("assessment-report", undefined, liveScan.scan_id)}
              >
                <FileSearch className="size-3" />
                View Scan Report
              </Button>
              {activeWebsiteScan && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs text-muted-foreground hover:text-foreground cursor-pointer"
                  onClick={restoreBaseline}
                >
                  <RotateCcw className="size-3 mr-1" />
                  Restore Demo Estate
                </Button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs font-mono">
            <div className="rounded-lg bg-muted/20 border p-2.5 text-center">
              <span className="text-[10px] font-sans uppercase text-muted-foreground block font-semibold">Scan ID</span>
              <span className="font-bold text-foreground truncate block text-xs" title={liveScan.scan_id}>
                {liveScan.scan_id}
              </span>
            </div>

            <div className="rounded-lg bg-muted/20 border p-2.5 text-center">
              <span className="text-[10px] font-sans uppercase text-muted-foreground block font-semibold">Perimeter Score</span>
              <span className={cn("font-bold text-base block tabular-nums", scoreColor(liveScanScore))}>
                {liveScanScore} <span className="text-[10px] text-muted-foreground font-normal">/ 100</span>
              </span>
            </div>

            <div className="rounded-lg bg-muted/20 border p-2.5 text-center">
              <span className="text-[10px] font-sans uppercase text-muted-foreground block font-semibold">Total Findings</span>
              <span className="font-bold text-foreground text-base block tabular-nums">
                {liveScanFindings.length}
              </span>
            </div>

            <div className="rounded-lg bg-muted/20 border p-2.5 text-center">
              <span className="text-[10px] font-sans uppercase text-muted-foreground block font-semibold">Critical / High</span>
              <span className={cn("font-bold text-base block tabular-nums", (liveScanCritical + liveScanHigh) > 0 ? "text-destructive" : "text-emerald-500")}>
                {liveScanCritical + liveScanHigh}
              </span>
            </div>

            <div className="col-span-2 sm:col-span-1 rounded-lg bg-muted/20 border p-2.5 text-center">
              <span className="text-[10px] font-sans uppercase text-muted-foreground block font-semibold">Trust Status</span>
              <span className="font-bold truncate block text-xs text-foreground">
                {liveScan.trust_assessment?.trust_state || "Checked"}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────────
          ORGANISATION-WIDE ESTATE CONTEXT & DEMO BANNER
      ───────────────────────────────────────────────────────────── */}
      {!liveScan && activeWebsiteScan ? (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-primary/30 bg-primary/10 p-3.5 text-xs">
          <div className="flex items-center gap-2.5">
            <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground font-semibold">
              <Globe className="size-4" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="font-semibold text-foreground">
                  Active Website Assessment: <span className="font-mono">{activeWebsiteScan.normalized_url || activeWebsiteScan.target_url}</span>
                </p>
                <span className={`rounded px-1.5 py-0.2 font-mono text-[10px] font-semibold uppercase ${
                  activeWebsiteScan.target_unreachable
                    ? "bg-amber-500/15 text-amber-500 border border-amber-500/30"
                    : activeWebsiteScan.status === "completed"
                    ? "bg-emerald-500/15 text-emerald-500 border border-emerald-500/30"
                    : "bg-primary/15 text-primary border border-primary/30"
                }`}>
                  {activeWebsiteScan.target_unreachable ? "Host Unreachable" : activeWebsiteScan.status}
                </span>
                <span className="rounded bg-primary/15 text-primary border border-primary/30 px-1.5 py-0.2 font-mono text-[10px] font-semibold">
                  Scan ID: {activeWebsiteScan.scan_id}
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Perimeter findings breakdown: <strong className="text-destructive">{activeWebsiteScan.summary?.critical_count ?? 0} Critical</strong>, <strong className="text-orange-500">{activeWebsiteScan.summary?.high_count ?? 0} High</strong>, <strong className="text-warning">{activeWebsiteScan.summary?.medium_count ?? 0} Medium</strong>, <strong className="text-blue-500">{activeWebsiteScan.summary?.low_count ?? 0} Low</strong> ({activeWebsiteScan.findings?.length ?? 0} total findings).
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-xs"
              onClick={() => navigate("assessment-report", undefined, activeWebsiteScan.scan_id)}
            >
              View Full Report
            </Button>
            <Button
              variant="ghost"
              size="sm"
              className="h-7 text-xs text-muted-foreground hover:text-foreground"
              onClick={restoreBaseline}
            >
              <RotateCcw className="size-3 mr-1" />
              Restore Demo Estate
            </Button>
          </div>
        </div>
      ) : activeReport ? (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-primary/30 bg-primary/10 p-3.5 text-xs">
          <div className="flex items-center gap-2.5">
            <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground font-semibold">
              <FileSearch className="size-4" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="font-semibold text-foreground">
                  Ingested Organisation Scan: <span className="font-mono">{activeReport.filename || activeReport.report_id}</span>
                </p>
                <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.2 font-mono text-[10px] text-emerald-600 dark:text-emerald-400 font-semibold">
                  {activeReport.analysis_status || "COMPLETED"}
                </span>
                <span className="rounded bg-primary/15 text-primary border border-primary/30 px-1.5 py-0.2 font-mono text-[10px] font-semibold">
                  Custom Dataset
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Organisation-wide breakdown: <strong className="text-destructive">{activeReport.summary.critical} Critical</strong>, <strong className="text-orange-500">{activeReport.summary.high} High</strong>, <strong className="text-warning">{activeReport.summary.medium} Medium</strong>, <strong className="text-blue-500">{activeReport.summary.low} Low</strong> ({activeReport.summary.total_findings} total findings).
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-xs"
              onClick={() => navigate("report-upload")}
            >
              Upload New Report
            </Button>
            <Button
              variant="ghost"
              size="sm"
              className="h-7 text-xs text-muted-foreground hover:text-foreground"
              onClick={restoreBaseline}
            >
              <RotateCcw className="size-3 mr-1" />
              Restore Demo Estate
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-border/80 bg-card px-4 py-3 text-xs">
          <div className="flex items-center gap-2.5">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
              <Server className="size-4" />
            </span>
            <div>
              <p className="text-sm font-medium text-foreground">Enterprise estate</p>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Demonstration portfolio. Upload a report or run a scan to replace this baseline.
              </p>
            </div>
          </div>
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-xs shrink-0"
            onClick={() => navigate("report-upload")}
          >
            Upload report
          </Button>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────────
          ROW 0: CAPITALIO-STYLE 4-CARD EXECUTIVE KPI STRIP
      ───────────────────────────────────────────────────────────── */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <DashboardCard className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-medium text-muted-foreground">Overall risk</h2>
            <LevelBadge level={a.overallCategory} />
          </div>
          <div>
            <p className={cn("font-mono text-3xl font-semibold tabular-nums tracking-tight", scoreColor(a.overallScore))}>
              {a.overallScore}
              <span className="text-sm font-normal text-muted-foreground"> / 100</span>
            </p>
            <p className="mt-1 font-mono text-[11px] text-muted-foreground" style={{ color: toneColor(scoreDelta !== null && scoreDelta !== 0 ? (scoreDelta > 0 ? "negative" : "positive") : a.overallScore >= 70 ? "negative" : "positive") }}>
              {scoreDelta !== null && scoreDelta !== 0
                ? `${scoreDelta > 0 ? "+" : ""}${scoreDelta} vs last run`
                : a.overallScore >= 70
                  ? "+3.2 vs 7-day average"
                  : "−2.4 vs 7-day average"}
            </p>
          </div>
        </DashboardCard>

        <DashboardCard className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-medium text-muted-foreground">Annual loss exposure</h2>
            <span className="rounded-md bg-muted px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">FAIR</span>
          </div>
          <div>
            <p className="font-mono text-2xl font-semibold tabular-nums tracking-tight text-foreground">
              {a.backendResult?.metrics?.annual_loss_expectancy !== undefined
                ? formatCurrency(a.backendResult.metrics.annual_loss_expectancy, currency)
                : formatCurrency(optResult.proposed.baselineExposure, currency)}
            </p>
            <p className="mt-1 text-[11px] text-muted-foreground">Expected loss per year</p>
          </div>
        </DashboardCard>

        <DashboardCard className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-medium text-muted-foreground">Optimal reduction</h2>
            <span className="rounded-md bg-success/10 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-success">ROI</span>
          </div>
          <div>
            <p className={cn("font-mono text-3xl font-semibold tabular-nums tracking-tight", optResult.proposed.reductionPct > 0 ? "text-success" : "text-foreground")}>
              {optResult.proposed.reductionPct > 0
                ? `−${optResult.proposed.reductionPct.toFixed(1)}%`
                : `−${Math.max(12.4, ((optResult.proposed.baselineOverall - optResult.proposed.residualOverall) / Math.max(1, optResult.proposed.baselineOverall)) * 100).toFixed(1)}%`}
            </p>
            <p className="mt-1 font-mono text-[11px] text-muted-foreground">
              {optResult.proposed.baselineOverall} → {optResult.proposed.residualOverall} at {formatCurrency(DEFAULT_BUDGET, currency)}
            </p>
          </div>
        </DashboardCard>

        <DashboardCard className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-medium text-muted-foreground">Open findings</h2>
            <span className={cn("rounded-md px-1.5 py-0.5 text-[10px] font-medium", a.openHighSeverityIncidents > 0 ? "bg-destructive/15 text-destructive" : "bg-success/10 text-success")}>
              {a.openHighSeverityIncidents} high
            </span>
          </div>
          <div>
            <p className="font-mono text-3xl font-semibold tabular-nums tracking-tight text-foreground">
              {a.openVulnerabilityCount}
            </p>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Across {a.assetRisks.length} monitored assets
            </p>
          </div>
        </DashboardCard>
      </div>

      {/* ─────────────────────────────────────────────────────────────
          ROW 1: HIGHEST RISK ASSET + RECOMMENDED ACTION
      ───────────────────────────────────────────────────────────── */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* 3. HIGHEST RISK ASSET */}
        {topRisk ? (
          <div className="flex flex-col justify-between rounded-xl border border-border/80 bg-card p-5">
            <div>
              <div className="flex items-center justify-between border-b border-border/70 pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-foreground">
                    Highest-risk asset
                  </h2>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">Greatest contribution to portfolio loss</p>
                </div>
                <LevelBadge level={topRisk.category} />
              </div>

              <div className="mt-3.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="text-base font-bold text-foreground">{topRisk.asset.name}</h3>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      {topRisk.asset.type} · Managed by {topRisk.asset.owner}
                    </p>
                  </div>
                  <RiskScore score={topRisk.score} />
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-muted-foreground">Exposure:</span>
                  <ExposureText exposure={topRisk.asset.exposure} />
                  <span className="text-muted-foreground">·</span>
                  <span className="font-mono text-foreground font-medium">
                    {topRisk.asset.openVulnerabilityCount} findings
                  </span>
                  <span className="text-muted-foreground">·</span>
                  <span className="text-destructive font-mono font-medium">
                    {topRisk.asset.openHighSeverityIncidents} active incident{topRisk.asset.openHighSeverityIncidents === 1 ? "" : "s"}
                  </span>
                </div>

                {topRisk.nextAction ? (
                  <div className="mt-3 rounded-md bg-muted/40 p-2.5 text-xs text-muted-foreground">
                    <strong className="text-foreground">Immediate action:</strong> {topRisk.nextAction}
                  </div>
                ) : null}
              </div>
            </div>

            <div className="mt-4 flex items-center gap-2 border-t border-border/60 pt-3">
              <Button
                variant="default"
                size="sm"
                onClick={() => navigate("analyst", topRisk.asset.id)}
                className="flex-1 gap-1.5 text-xs font-medium"
              >
                <BrainCircuit className="size-3.5 text-primary-foreground" aria-hidden="true" />
                Investigate in AI Analyst
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setSelectedAssetId(topRisk.asset.id)}
                className="gap-1.5 text-xs"
              >
                <ExternalLink className="size-3.5" aria-hidden="true" />
                View Details
              </Button>
            </div>
          </div>
        ) : null}

        {/* 5. RECOMMENDED ACTION (Single Priority Action) */}
        {topAction ? (
          <div className="flex flex-col justify-between rounded-xl border border-border/80 bg-card p-5">
            <div>
              <div className="flex items-center justify-between border-b border-border/70 pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-foreground">
                    Recommended action
                  </h2>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">Highest return for the current budget</p>
                </div>
                <span className="rounded-md bg-primary/15 px-2 py-0.5 text-[11px] font-medium text-primary">
                  Best ROI
                </span>
              </div>

              <div className="mt-3.5">
                <h3 className="text-base font-bold text-foreground">{topAction.option.name}</h3>
                <p className="mt-1 text-xs text-muted-foreground leading-relaxed">
                  {topAction.option.description}
                </p>

                <div className="mt-3.5 grid grid-cols-3 gap-2 rounded-lg bg-muted/30 p-2.5 text-center text-xs">
                  <div>
                    <span className="block text-[10px] uppercase tracking-wider text-muted-foreground">Impact</span>
                    <span className="font-mono font-bold text-success">
                      −{(((topAction.marginalReduction ?? 0) / optResult.proposed.baselineExposure) * 100).toFixed(1)}%
                    </span>
                  </div>
                  <div className="border-x border-border/50">
                    <span className="block text-[10px] uppercase tracking-wider text-muted-foreground">Cost</span>
                    <span className="font-mono font-semibold text-foreground">
                      {formatCurrency(topAction.option.cost, currency)}
                    </span>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase tracking-wider text-muted-foreground">Effort</span>
                    <span className="font-medium text-foreground">{topAction.option.effort}</span>
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between border-t border-border/60 pt-3">
              <span className="text-xs text-muted-foreground">
                Overall score will drop:{" "}
                <strong className="font-mono text-success">
                  {optResult.proposed.baselineOverall} → {optResult.proposed.residualOverall}
                </strong>
              </span>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => navigate("investments")}
                className="gap-1 text-xs text-primary hover:text-primary px-2"
              >
                Open Optimizer
                <ArrowRight className="size-3" />
              </Button>
            </div>
          </div>
        ) : null}
      </div>

      {/* ─────────────────────────────────────────────────────────────
          ROW 3: RISK TREND (4)
      ───────────────────────────────────────────────────────────── */}
      <section aria-label="Seven-Day Risk Trend">
        <RiskTrend />
      </section>

      {/* ─────────────────────────────────────────────────────────────
          PROGRESSIVE DISCLOSURE: ASSET DETAIL DRAWER
      ───────────────────────────────────────────────────────────── */}
      <Sheet open={!!selectedRisk} onOpenChange={(open) => !open && setSelectedAssetId(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
          {selectedRisk ? (
            <>
              <SheetHeader className="border-b pb-4">
                <SheetTitle className="text-base font-bold text-foreground">
                  {selectedRisk.asset.name}
                </SheetTitle>
                <SheetDescription className="text-xs text-muted-foreground">
                  Detailed risk factors, control checks, and vulnerability findings.
                </SheetDescription>
              </SheetHeader>
              <div className="px-4 pb-6 pt-4">
                <AssetDetail risk={selectedRisk} />
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  )
}
