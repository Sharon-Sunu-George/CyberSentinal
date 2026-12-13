"use client"

import { formatCurrency } from "@/lib/format"
import type { CurrencyCode } from "@/lib/types"
import type { WizardAssessmentData } from "../risk-assessment-view"

interface SectorBenchmark {
  threatProfile: string
  regimes: string[]
  baselineAleUsd: number
  primaryActor: string
}

const SECTOR_BENCHMARKS: Record<string, SectorBenchmark> = {
  "Financial Services / FinTech": {
    threatProfile: "High-Frequency Ransomware & Wire Fraud",
    regimes: ["PCI-DSS v4.0", "SOC 2 Type II", "GLBA", "ISO 27001"],
    baselineAleUsd: 620000,
    primaryActor: "Financially Motivated APT / eCrime",
  },
  "Healthcare & Life Sciences": {
    threatProfile: "PHI Extortion & Operational Disruption",
    regimes: ["HIPAA", "HITECH", "HITRUST CSF", "ISO 27001"],
    baselineAleUsd: 540000,
    primaryActor: "Ransomware Affiliates",
  },
  "E-Commerce & Retail": {
    threatProfile: "Payment Skimming, Credential Stuffing & API Abuse",
    regimes: ["PCI-DSS v4.0", "GDPR", "CCPA"],
    baselineAleUsd: 380000,
    primaryActor: "Automated Botnets & Magecart",
  },
  "Critical Infrastructure & Energy": {
    threatProfile: "OT/ICS Sabotage & Supply-Chain Intrusion",
    regimes: ["NERC CIP", "NIS2", "IEC 62443"],
    baselineAleUsd: 890000,
    primaryActor: "Nation-State Actors",
  },
  "SaaS & Cloud Software": {
    threatProfile: "Multi-Tenant Data Exposure & CI/CD Compromise",
    regimes: ["SOC 2 Type II", "ISO 27001", "GDPR"],
    baselineAleUsd: 440000,
    primaryActor: "Cloud Credential Harvesters",
  },
  "Government & Public Sector": {
    threatProfile: "Espionage, Zero-Day Exploitation & DDoS",
    regimes: ["FedRAMP", "NIST 800-53", "FISMA"],
    baselineAleUsd: 510000,
    primaryActor: "State-Sponsored Espionage",
  },
  "Manufacturing & Industrial": {
    threatProfile: "Plant Downtime Extortion & IP Theft",
    regimes: ["NIST CSF", "ISO 27001", "TISAX"],
    baselineAleUsd: 470000,
    primaryActor: "Ransomware & Industrial Espionage",
  },
  "Professional Services": {
    threatProfile: "BEC, Client Data Leakage & Phishing",
    regimes: ["SOC 2", "ISO 27001", "GDPR"],
    baselineAleUsd: 290000,
    primaryActor: "Phishing & Insider / BEC Groups",
  },
}

const DEFAULT_BENCHMARK: SectorBenchmark = {
  threatProfile: "Credential Compromise & Vulnerability Exploitation",
  regimes: ["ISO 27001", "SOC 2 Type II", "NIST CSF"],
  baselineAleUsd: 350000,
  primaryActor: "Opportunistic & Targeted Threat Actors",
}

export function FairCalibrationRail({
  currentStep,
  data,
  currency,
}: {
  currentStep: number
  data: WizardAssessmentData
  currency: CurrencyCode
}) {
  const sector = SECTOR_BENCHMARKS[data.industry_type] || DEFAULT_BENCHMARK
  const activeControlsCount = Object.values(data.security_controls).filter(Boolean).length

  // Live Vulnerability Probability derived from Step 3 controls (mirrors applyBaselineVulnProb)
  const missingCount = 5 - activeControlsCount
  const baseVulnFromControls = Math.min(
    0.95,
    Math.max(0.08, 0.12 + missingCount * 0.13 + (data.has_known_vulnerabilities ? 0.15 : 0)),
  )
  const displayVulnProb = currentStep >= 4 ? data.vulnerability_probability : baseVulnFromControls

  const exposureMultiplier =
    data.internet_exposure === "Internet-facing"
      ? 2.4
      : data.internet_exposure === "Internally accessible"
        ? 1.2
        : 0.6

  const lef = Number(data.threat_event_frequency || 0) * Number(displayVulnProb || 0)
  const sle = Number(data.direct_loss || 0) + Number(data.indirect_loss || 0)
  const ale = lef * sle
  const mitigatedAle =
    Number(data.threat_event_frequency || 0) *
    Number(data.mitigated_vulnerability_probability || 0) *
    sle
  const annualRiskReduction = Math.max(0, ale - mitigatedAle)
  const budget = Number(data.proposed_security_cost || 0)
  const projectedRoiPct = budget > 0 ? ((annualRiskReduction - budget) / budget) * 100 : 0

  return (
    <aside className="rounded-2xl border border-indigo-400/20 bg-[#080A14]/90 divide-y divide-indigo-400/15 overflow-hidden">
      {/* Header */}
      <div className="p-5 flex items-center justify-between gap-3">
        <div>
          <span className="font-mono text-[10px] uppercase tracking-widest text-indigo-300/80 block">
            LIVE FAIR CALIBRATION
          </span>
          <h2 className="text-sm font-semibold text-white mt-0.5">
            {currentStep === 1 && "Sector Threat & Compliance"}
            {currentStep === 2 && "Asset Exposure & Valuation"}
            {currentStep === 3 && "Control Hygiene & Susceptibility"}
            {currentStep === 4 && "Real-Time Loss Telemetry"}
            {currentStep >= 5 && "Executive ROSI & Readiness"}
          </h2>
        </div>
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-emerald-400">
          <span className="size-1.5 rounded-full bg-emerald-400 animate-pulse" aria-hidden="true" />
          Live
        </span>
      </div>

      {/* Step 1: Sector Threat Profile & Compliance */}
      {currentStep === 1 && (
        <>
          <div className="p-5 space-y-3">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Selected Sector
              </span>
              <span className="text-sm font-medium text-white mt-0.5 block">
                {data.industry_type || "General Enterprise"}
              </span>
            </div>
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Primary Threat Profile
              </span>
              <span className="text-xs text-zinc-300 mt-0.5 block">{sector.threatProfile}</span>
            </div>
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Dominant Adversary
              </span>
              <span className="text-xs text-zinc-300 mt-0.5 block">{sector.primaryActor}</span>
            </div>
          </div>

          <div className="p-5 space-y-2.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
              Applicable Compliance Regimes
            </span>
            <div className="flex flex-wrap gap-1.5">
              {sector.regimes.map((reg) => (
                <span
                  key={reg}
                  className="rounded-md border border-indigo-400/20 bg-indigo-500/10 px-2 py-0.5 font-mono text-[11px] text-indigo-200"
                >
                  {reg}
                </span>
              ))}
            </div>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Baseline Sector ALE
              </span>
              <span className="text-[11px] text-muted-foreground">Industry median benchmark</span>
            </div>
            <span className="font-mono text-lg font-semibold tabular-nums text-white">
              {formatCurrency(sector.baselineAleUsd, currency)}
              <span className="text-xs font-normal text-muted-foreground"> / yr</span>
            </span>
          </div>
        </>
      )}

      {/* Step 2: Asset Exposure Multiplier & Valuation-at-Risk */}
      {currentStep === 2 && (
        <>
          <div className="p-5 space-y-3">
            <div className="flex items-baseline justify-between">
              <span className="text-xs text-muted-foreground">Target Asset</span>
              <span className="text-xs font-medium text-white truncate max-w-[200px]">
                {data.asset_name || "Unassigned"}
              </span>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-xs text-muted-foreground">Asset Classification</span>
              <span className="font-mono text-xs text-zinc-200">{data.asset_type}</span>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-xs text-muted-foreground">Criticality Tier</span>
              <span className="font-mono text-xs font-semibold text-indigo-300">
                {data.business_criticality}
              </span>
            </div>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Exposure Multiplier
              </span>
              <span className="text-xs text-zinc-400">{data.internet_exposure}</span>
            </div>
            <span className="font-mono text-2xl font-semibold tabular-nums text-amber-400">
              {exposureMultiplier.toFixed(1)}×
            </span>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Valuation-at-Risk
              </span>
              <span className="text-[11px] text-muted-foreground">Total asset replacement &amp; data value</span>
            </div>
            <span className="font-mono text-lg font-semibold tabular-nums text-white">
              {formatCurrency(data.asset_value || 0, currency)}
            </span>
          </div>
        </>
      )}

      {/* Step 3: Live Vulnerability Probability Meter */}
      {currentStep === 3 && (
        <>
          <div className="p-5 space-y-3">
            <div className="flex items-baseline justify-between">
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Live Vulnerability Probability
              </span>
              <span className="font-mono text-2xl font-semibold tabular-nums text-white">
                {(baseVulnFromControls * 100).toFixed(0)}%
              </span>
            </div>
            <div className="h-2 w-full rounded-full bg-white/[0.08] overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  baseVulnFromControls >= 0.65
                    ? "bg-destructive"
                    : baseVulnFromControls >= 0.35
                      ? "bg-amber-400"
                      : "bg-emerald-400"
                }`}
                style={{ width: `${Math.round(baseVulnFromControls * 100)}%` }}
              />
            </div>
            <p className="text-[11px] text-muted-foreground">
              Toggling defensive controls dynamically lowers breach susceptibility before Step 4 calibration.
            </p>
          </div>

          <div className="p-5 space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-muted-foreground">Controls Enforced</span>
              <span className="font-mono tabular-nums text-emerald-400">{activeControlsCount} / 5</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Known Vulnerabilities</span>
              <span className="font-mono text-zinc-200">
                {data.has_known_vulnerabilities ? data.scanner_finding_severity : "None Reported"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Incident History (24m)</span>
              <span className="font-mono text-zinc-200 truncate max-w-[170px]">
                {data.recent_incident_history}
              </span>
            </div>
          </div>
        </>
      )}

      {/* Step 4: Live Projected LEF, SLE, and ALE */}
      {currentStep === 4 && (
        <>
          <div className="p-5 grid grid-cols-2 gap-4">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Projected LEF
              </span>
              <span className="font-mono text-xl font-semibold tabular-nums text-white mt-1 block">
                {lef.toFixed(2)}
                <span className="text-xs font-normal text-muted-foreground"> / yr</span>
              </span>
            </div>
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Single Loss (SLE)
              </span>
              <span className="font-mono text-xl font-semibold tabular-nums text-white mt-1 block">
                {formatCurrency(sle, currency)}
              </span>
            </div>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-indigo-300 block">
                Annualized Loss (ALE)
              </span>
              <span className="text-[11px] text-muted-foreground">LEF × SLE expected annual exposure</span>
            </div>
            <span className="font-mono text-2xl font-semibold tabular-nums text-destructive">
              {formatCurrency(ale, currency)}
            </span>
          </div>

          <div className="p-5 flex items-baseline justify-between text-xs">
            <span className="text-muted-foreground">Projected Risk Reduction</span>
            <span className="font-mono font-semibold tabular-nums text-emerald-400">
              −{formatCurrency(annualRiskReduction, currency)} / yr
            </span>
          </div>
        </>
      )}

      {/* Step 5+: Executive Risk Readiness & ROSI Preview */}
      {currentStep >= 5 && (
        <>
          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Baseline ALE
              </span>
              <span className="text-[11px] text-muted-foreground">Pre-mitigation annual exposure</span>
            </div>
            <span className="font-mono text-xl font-semibold tabular-nums text-destructive">
              {formatCurrency(ale, currency)}
            </span>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground block">
                Mitigated ALE
              </span>
              <span className="text-[11px] text-muted-foreground">Post-investment residual exposure</span>
            </div>
            <span className="font-mono text-xl font-semibold tabular-nums text-emerald-400">
              {formatCurrency(mitigatedAle, currency)}
            </span>
          </div>

          <div className="p-5 flex items-baseline justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-indigo-300 block">
                Projected Security ROI
              </span>
              <span className="text-[11px] text-muted-foreground">
                On {formatCurrency(budget, currency)} proposed spend
              </span>
            </div>
            <span
              className={`font-mono text-2xl font-semibold tabular-nums ${
                projectedRoiPct >= 0 ? "text-emerald-400" : "text-amber-400"
              }`}
            >
              {projectedRoiPct >= 0 ? "+" : ""}
              {projectedRoiPct.toFixed(0)}%
            </span>
          </div>
        </>
      )}

      {/* Persistent FAIR Formula Footer */}
      <div className="px-5 py-3.5 bg-white/[0.02] flex items-center justify-between font-mono text-[11px] text-muted-foreground">
        <span>FAIR: LEF × SLE = ALE</span>
        <span className="tabular-nums text-zinc-300">
          {lef.toFixed(2)} × {formatCurrency(sle, currency)}
        </span>
      </div>
    </aside>
  )
}
