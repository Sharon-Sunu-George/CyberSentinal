"use client"

import { useState } from "react"
import { AnimatePresence, motion } from "motion/react"
import {
  ArrowLeft,
  ArrowRight,
  BrainCircuit,
  Building2,
  CheckCircle2,
  Cloud,
  Database,
  Factory,
  Flame,
  Globe,
  HelpCircle,
  Info,
  Landmark,
  RotateCcw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShoppingBag,
  Sparkles,
  Stethoscope,
  Zap,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import HoldButton from "@/components/kokonutui/hold-button"
import { useAppState } from "@/components/app/app-state"
import { apiClient } from "@/lib/api-client"
import { formatCurrency, formatINR } from "@/lib/format"
import { FairCalibrationRail } from "./risk-assessment/fair-calibration-rail"

// Types
export interface SecurityControlConfig {
  id: "mfa" | "edr" | "patching" | "segmentation" | "backup"
  name: string
  label: string
  description: string
  riskImpactNote: string
}

export const SECURITY_CONTROLS_META: SecurityControlConfig[] = [
  {
    id: "mfa",
    name: "Multi-Factor Authentication (MFA)",
    label: "Enforced MFA",
    description: "Requires hardware keys, authenticator apps, or push tokens across privileged and user accounts.",
    riskImpactNote: "Absence allows single credential compromise to yield direct unauthorized access.",
  },
  {
    id: "edr",
    name: "Endpoint Detection & Response (EDR)",
    label: "Active EDR / XDR",
    description: "Continuous behavioral telemetry, memory exploit detection, and automated host isolation.",
    riskImpactNote: "Absence increases adversary dwell time and lateral movement likelihood.",
  },
  {
    id: "patching",
    name: "Automated Vulnerability Patching",
    label: "Automated Patching",
    description: "SLA-driven patch cycles (<14 days for critical CVEs) across OS, libraries, and containers.",
    riskImpactNote: "Absence leaves known publicly exploitable vulnerabilities unmitigated.",
  },
  {
    id: "segmentation",
    name: "Micro-Segmentation & Zero-Trust Network",
    label: "Network Segmentation",
    description: "Strict ACLs, firewall boundaries, and isolation between public dmz, apps, and sensitive data stores.",
    riskImpactNote: "Absence allows an edge breach to immediately reach internal database assets.",
  },
  {
    id: "backup",
    name: "Isolated & Immutable Backups",
    label: "Immutable Backups",
    description: "Air-gapped, WORM-protected backups with verified offline recovery procedures.",
    riskImpactNote: "Absence exposes the organization to catastrophic unrecoverable ransomware extortion.",
  },
]

export interface WizardAssessmentData {
  // Step 1: Organisation profile
  org_name: string
  industry_type: string
  org_description: string
  main_business_asset: string

  // Step 2: Critical asset profile
  asset_name: string
  asset_type: string
  business_criticality: "Low" | "Medium" | "High" | "Critical"
  asset_value: number
  internet_exposure: "Internet-facing" | "Internally accessible" | "Isolated / Air-gapped"
  // Adaptive Step 2 questions
  public_fqdn_or_endpoint: string
  has_api_or_third_party_gateway: boolean
  data_sensitivity: "Public" | "Internal" | "Confidential / PII" | "Restricted Financial"

  // Step 3: Security posture
  has_known_vulnerabilities: boolean
  known_vulnerabilities_details: string
  scanner_finding_severity: "None" | "Low" | "Medium" | "High" | "Critical"
  security_controls: {
    mfa: boolean
    edr: boolean
    patching: boolean
    segmentation: boolean
    backup: boolean
  }
  recent_incident_history: "None in past 24m" | "Minor probe / thwarted" | "Active incident or breach within 12m"

  // Step 4: Threat & Financial Impact (FAIR parameters)
  threat_event_frequency: number
  tef_is_estimated: boolean
  vulnerability_probability: number
  vuln_is_estimated: boolean
  direct_loss: number
  direct_loss_is_estimated: boolean
  indirect_loss: number
  indirect_loss_is_estimated: boolean
  proposed_security_cost: number
  mitigated_vulnerability_probability: number
}

const DEFAULT_WIZARD_DATA: WizardAssessmentData = {
  org_name: "FinSecure Technologies",
  industry_type: "Financial Services / FinTech",
  org_description: "Cloud-native payments processing platform serving 1.2M cardholders.",
  main_business_asset: "Customer Core Banking & PII Database",

  asset_name: "Customer Core Banking & PII Database",
  asset_type: "Database / Data Store",
  business_criticality: "Critical",
  asset_value: 5000000,
  internet_exposure: "Internet-facing",
  public_fqdn_or_endpoint: "api.finsecure.internal.domain/v2",
  has_api_or_third_party_gateway: true,
  data_sensitivity: "Restricted Financial",

  has_known_vulnerabilities: true,
  known_vulnerabilities_details: "Legacy auth endpoint, unpatched OpenSSL TLS library",
  scanner_finding_severity: "High",
  security_controls: {
    mfa: true,
    edr: false,
    patching: false,
    segmentation: true,
    backup: true,
  },
  recent_incident_history: "Minor probe / thwarted",

  threat_event_frequency: 2.0,
  tef_is_estimated: false,
  vulnerability_probability: 0.35,
  vuln_is_estimated: false,
  direct_loss: 150000,
  direct_loss_is_estimated: false,
  indirect_loss: 300000,
  indirect_loss_is_estimated: false,
  proposed_security_cost: 50000,
  mitigated_vulnerability_probability: 0.1,
}

// Preset options for streamlined selection
const INDUSTRY_PRESETS = [
  "Financial Services / FinTech",
  "Healthcare & Life Sciences",
  "E-Commerce & Retail",
  "Critical Infrastructure & Energy",
  "SaaS & Cloud Software",
  "Government & Public Sector",
  "Manufacturing & Industrial",
  "Professional Services",
]

const ASSET_TYPE_PRESETS = [
  "Database / Data Store",
  "Web Application / Portal",
  "Cloud Infrastructure / Kubernetes",
  "API Gateway / Microservice",
  "Identity & Access Provider (IdP)",
  "Payment Switch / Transaction Gateway",
  "Internal Network / Active Directory",
  "CI/CD Pipeline / Source Code",
]

const LUMINOUS_PANEL_STYLE = {
  background:
    "radial-gradient(125% 85% at 50% 100%, rgba(99, 102, 241, 0.22) 0%, rgba(16, 18, 36, 0.86) 55%, rgba(8, 10, 18, 0.96) 100%)",
  boxShadow:
    "inset 0 1px 0 0 rgba(255, 255, 255, 0.15), 0 20px 50px -20px rgba(79, 70, 229, 0.22)",
} as const

const ACTIVE_TILE_CLASS =
  "border-indigo-400/50 bg-indigo-500/[0.10] text-white shadow-[inset_0_1px_0_0_rgba(255,255,255,0.12)]"
const INACTIVE_TILE_CLASS =
  "border-white/[0.08] bg-white/[0.02] text-zinc-300 hover:border-indigo-400/30 hover:bg-white/[0.04]"

export function RiskAssessmentView() {
  const { navigate, recordRiskAssessment, currency } = useAppState()

  // Wizard state: 1 to 4 are form steps, 5 is Review, 6 is Calculation/Analysis transition
  const [currentStep, setCurrentStep] = useState<number>(1)
  const [direction, setDirection] = useState<number>(1)
  const [data, setData] = useState<WizardAssessmentData>(DEFAULT_WIZARD_DATA)

  const goToStep = (nextStep: number) => {
    setDirection(nextStep >= currentStep ? 1 : -1)
    setCurrentStep(nextStep)
  }

  // Step-level validation errors
  const [errors, setErrors] = useState<Record<string, string>>({})

  // Analysis / execution state
  const [calculating, setCalculating] = useState(false)
  const [calcStatusMessage, setCalcStatusMessage] = useState("")
  const [calcProgressPercent, setCalcProgressPercent] = useState(0)
  const [calculationError, setCalculationError] = useState<string | null>(null)

  // Contextual help drawer toggle
  const [showHelp, setShowHelp] = useState(false)

  // Updaters
  const updateData = <K extends keyof WizardAssessmentData>(key: K, value: WizardAssessmentData[K]) => {
    setData((prev) => ({ ...prev, [key]: value }))
    if (errors[key]) {
      setErrors((prev) => {
        const next = { ...prev }
        delete next[key]
        return next
      })
    }
  }

  const toggleControl = (controlId: keyof WizardAssessmentData["security_controls"]) => {
    setData((prev) => ({
      ...prev,
      security_controls: {
        ...prev.security_controls,
        [controlId]: !prev.security_controls[controlId],
      },
    }))
  }

  // Baseline Estimator Helpers
  const applyBaselineTEF = () => {
    // Standard empirical baseline based on exposure and industry
    let est = 1.0
    if (data.internet_exposure === "Internet-facing") {
      est = data.industry_type.includes("Financial") || data.industry_type.includes("SaaS") ? 2.5 : 1.8
    } else if (data.internet_exposure === "Internally accessible") {
      est = 0.8
    } else {
      est = 0.2
    }
    setData((prev) => ({
      ...prev,
      threat_event_frequency: est,
      tef_is_estimated: true,
    }))
  }

  const applyBaselineVulnProb = () => {
    // Calculate empirical vulnerability probability based on configured controls & scanner status
    let base = 0.50
    const ctrlCount = Object.values(data.security_controls).filter(Boolean).length
    base -= ctrlCount * 0.08 // each control reduces vulnerability probability

    if (data.has_known_vulnerabilities) {
      if (data.scanner_finding_severity === "Critical") base += 0.25
      else if (data.scanner_finding_severity === "High") base += 0.15
      else if (data.scanner_finding_severity === "Medium") base += 0.08
    }

    if (data.internet_exposure === "Internet-facing") base += 0.10
    if (data.internet_exposure === "Isolated / Air-gapped") base -= 0.20

    // Clamp between 0.05 and 0.95
    const clamped = Math.max(0.05, Math.min(0.95, Math.round(base * 100) / 100))

    setData((prev) => ({
      ...prev,
      vulnerability_probability: clamped,
      vuln_is_estimated: true,
      mitigated_vulnerability_probability: Math.max(0.02, Math.round((clamped * 0.3) * 100) / 100),
    }))
  }

  const applyBaselineLossEstimates = () => {
    // Conservative baseline loss: direct response ~ 3% of asset value, indirect ~ 6%
    const direct = Math.round(data.asset_value * 0.03)
    const indirect = Math.round(data.asset_value * 0.06)
    const proposedSec = Math.round(data.asset_value * 0.01)

    setData((prev) => ({
      ...prev,
      direct_loss: direct,
      direct_loss_is_estimated: true,
      indirect_loss: indirect,
      indirect_loss_is_estimated: true,
      proposed_security_cost: proposedSec > 0 ? proposedSec : 25000,
    }))
  }

  // Step Validation Logic
  const validateStep = (step: number): boolean => {
    const newErrors: Record<string, string> = {}

    if (step === 1) {
      if (!data.org_name.trim()) newErrors.org_name = "Organization name is required."
      if (!data.industry_type.trim()) newErrors.industry_type = "Industry type is required."
      if (!data.main_business_asset.trim()) newErrors.main_business_asset = "Main business asset/system is required."
    } else if (step === 2) {
      if (!data.asset_name.trim()) newErrors.asset_name = "Asset name is required."
      if (!data.asset_type.trim()) newErrors.asset_type = "Asset type is required."
      if (data.asset_value <= 0 || isNaN(data.asset_value)) {
        newErrors.asset_value = "Asset value must be a positive number greater than 0."
      }
      if (data.internet_exposure === "Internet-facing" && !data.public_fqdn_or_endpoint.trim()) {
        newErrors.public_fqdn_or_endpoint = "Please specify the public URL, API gateway, or domain endpoint."
      }
    } else if (step === 3) {
      if (data.has_known_vulnerabilities && !data.known_vulnerabilities_details.trim()) {
        newErrors.known_vulnerabilities_details = "Please summarize the scanner findings or reported issues."
      }
    } else if (step === 4) {
      if (data.threat_event_frequency < 0 || isNaN(data.threat_event_frequency)) {
        newErrors.threat_event_frequency = "Threat event frequency must be 0 or greater."
      }
      if (data.vulnerability_probability < 0 || data.vulnerability_probability > 1 || isNaN(data.vulnerability_probability)) {
        newErrors.vulnerability_probability = "Vulnerability probability must be between 0.0 and 1.0."
      }
      if (data.direct_loss < 0 || isNaN(data.direct_loss)) {
        newErrors.direct_loss = "Direct loss must be 0 or greater."
      }
      if (data.indirect_loss < 0 || isNaN(data.indirect_loss)) {
        newErrors.indirect_loss = "Indirect loss must be 0 or greater."
      }
      if (data.proposed_security_cost < 0 || isNaN(data.proposed_security_cost)) {
        newErrors.proposed_security_cost = "Proposed security investment must be 0 or greater."
      }
      if (
        data.mitigated_vulnerability_probability < 0 ||
        data.mitigated_vulnerability_probability > 1 ||
        isNaN(data.mitigated_vulnerability_probability)
      ) {
        newErrors.mitigated_vulnerability_probability = "Mitigated probability must be between 0.0 and 1.0."
      }
    }

    setErrors(newErrors)
    return Object.keys(newErrors).length === 0
  }

  const handleNext = () => {
    if (validateStep(currentStep)) {
      goToStep(Math.min(currentStep + 1, 5))
    }
  }

  const handleBack = () => {
    setErrors({})
    goToStep(Math.max(currentStep - 1, 1))
  }

  const handleReset = () => {
    setData(DEFAULT_WIZARD_DATA)
    setErrors({})
    setDirection(-1)
    setCurrentStep(1)
    setCalculationError(null)
  }

  // Submission & Real FastAPI Calculation
  const handleConfirmAndCalculate = async () => {
    // Final sanity check
    for (let s = 1; s <= 4; s++) {
      if (!validateStep(s)) {
        setCurrentStep(s)
        return
      }
    }

    // Move to step 6 (Analysis Transition)
    setCurrentStep(6)
    setCalculating(true)
    setCalculationError(null)
    setCalcProgressPercent(15)
    setCalcStatusMessage("Validating assessment parameters and FAIR model inputs…")

    // Construct backend payload compatible with FastAPI POST /api/v1/risk/assess
    const payload = {
      scenario_name: `${data.org_name} - ${data.asset_name} Risk Evaluation`,
      asset_name: data.asset_name,
      asset_value: Number(data.asset_value),
      threat_event_frequency: Number(data.threat_event_frequency),
      vulnerability_probability: Number(data.vulnerability_probability),
      direct_loss: Number(data.direct_loss),
      indirect_loss: Number(data.indirect_loss),
      proposed_security_cost: Number(data.proposed_security_cost),
      mitigated_vulnerability_probability: Number(data.mitigated_vulnerability_probability),
    }

    try {
      // Simulate real-time progress indicator stages
      await new Promise((res) => setTimeout(res, 350))
      setCalcProgressPercent(45)
      setCalcStatusMessage("Connecting to FastAPI quantitative risk engine (port 8000)…")

      await new Promise((res) => setTimeout(res, 300))
      setCalcProgressPercent(75)
      setCalcStatusMessage("Calculating Single Loss Expectancy (SLE), LEF, and Annual Loss Expectancy (ALE)…")

      const backendResponse = await apiClient.assessRisk(payload)

      setCalcProgressPercent(100)
      setCalcStatusMessage("Quantification complete! Calibrating dashboard and recording activity…")
      await new Promise((res) => setTimeout(res, 400))

      // Build dataset reflecting the user's wizard inputs so Overview/Explorer match accurately
      const exposureMap: Record<WizardAssessmentData["internet_exposure"], "Internet-facing" | "Internal"> = {
        "Internet-facing": "Internet-facing",
        "Internally accessible": "Internal",
        "Isolated / Air-gapped": "Internal",
      }
      const assetTypeMap: Record<string, "Web Server" | "Database" | "API Gateway" | "Identity Server" | "Backup System" | "Application Server" | "Network Appliance"> = {
        "Web Application": "Web Server",
        "Database": "Database",
        "API Gateway": "API Gateway",
        "Identity Provider": "Identity Server",
        "Backup System": "Backup System",
        "Network Appliance": "Network Appliance",
      }
      const sevCvssMap: Record<WizardAssessmentData["scanner_finding_severity"], number> = {
        Critical: 9.2,
        High: 7.5,
        Medium: 5.4,
        Low: 2.5,
        None: 0,
      }
      const hasFindings = data.has_known_vulnerabilities && data.scanner_finding_severity !== "None"
      const incidentCount =
        data.recent_incident_history === "Active incident or breach within 12m"
          ? 2
          : data.recent_incident_history === "Minor probe / thwarted"
          ? 1
          : 0

      const wizardAssetId = "asset-wizard-1"
      const wizardDataset = {
        assets: [
          {
            id: wizardAssetId,
            name: data.asset_name.trim() || "Assessed Business Asset",
            type: assetTypeMap[data.asset_type] || "Application Server",
            owner: data.org_name.trim() || "SecOps / Engineering",
            criticality: data.business_criticality,
            exposure: exposureMap[data.internet_exposure],
            threatEvidence: Math.min(1, Math.max(0.1, data.vulnerability_probability)),
            openHighSeverityIncidents: incidentCount,
            openVulnerabilityCount: hasFindings ? 1 : 0,
            controls: {
              mfa: (data.security_controls.mfa ? "Active" : "Missing") as "Active" | "Missing",
              edr: (data.security_controls.edr ? "Active" : "Missing") as "Active" | "Missing",
              patching: (data.security_controls.patching ? "Active" : "Missing") as "Active" | "Missing",
              segmentation: (data.security_controls.segmentation ? "Active" : "Missing") as "Active" | "Missing",
              backup: (data.security_controls.backup ? "Active" : "Missing") as "Active" | "Missing",
            },
          },
        ],
        vulnerabilities: hasFindings
          ? [
              {
                id: "vuln-wizard-1",
                demoId: `${data.scanner_finding_severity.toUpperCase()}-01`,
                title: data.known_vulnerabilities_details.trim() || `${data.scanner_finding_severity} vulnerability reported on ${data.asset_name}`,
                assetId: wizardAssetId,
                cvss: sevCvssMap[data.scanner_finding_severity],
                exploitStatus: (data.scanner_finding_severity === "Critical" ? "Public PoC" : "None known") as "Public PoC" | "None known",
                patchAvailable: true,
                remediated: false,
                lastAssessed: new Date().toISOString(),
                remediation: backendResponse.recommendation || "Apply vendor patch and enforce compensating controls.",
              },
            ]
          : [],
      }

      // Record in app state
      recordRiskAssessment(backendResponse, wizardDataset)

      // Navigate to overview dashboard
      navigate("overview")
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to connect to risk assessment engine"
      setCalculationError(
        `Quantitative calculation failed: ${msg}. Please verify that the FastAPI backend server is running on http://127.0.0.1:8000.`
      )
      setCalculating(false)
    }
  }

  // Progress percentage for wizard steps 1-5
  const wizardProgressPercent = Math.min(100, Math.round(((currentStep - 1) / 4) * 100))

  return (
    <div className="capitalio-dashboard relative flex min-h-svh w-full flex-col items-center justify-start overflow-hidden bg-[#04050A] p-4 md:p-8 text-foreground">
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 70% 40% at 50% -5%, rgba(79, 70, 229, 0.18), transparent 70%)",
        }}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-6xl space-y-6">
        {/* Top Header Bar */}
        <div className="flex items-center justify-between border-b border-border/80 pb-4">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => navigate("landing")}
            className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground cursor-pointer"
          >
            <ArrowLeft className="size-4" />
            Back to Home
          </Button>

          <div className="flex items-center gap-2">
            <span className="flex size-2 rounded-full bg-success animate-pulse" />
            <span className="text-xs font-semibold text-foreground">CyberSentinel Guided Assessment</span>
            <span className="text-xs text-muted-foreground hidden sm:inline">· FAIR Risk Wizard</span>
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setShowHelp(!showHelp)}
              className="text-xs text-muted-foreground hover:text-foreground cursor-pointer"
              title="Toggle Security Glossary & Help"
            >
              <HelpCircle className="size-4" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => navigate("settings")}
              className="text-xs text-muted-foreground hover:text-foreground cursor-pointer"
              title="Settings"
            >
              <Settings className="size-4" />
            </Button>
          </div>
        </div>

        {/* Wizard Header & Progress Indicator (Unboxed directly on #04050A canvas) */}
        {currentStep <= 5 && (
          <div className="space-y-4 border-b border-indigo-400/15 pb-6">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-white">
                  {currentStep === 1 && "Organisation Profile"}
                  {currentStep === 2 && "Critical Asset Profile & Exposure"}
                  {currentStep === 3 && "Security Posture & Control Hygiene"}
                  {currentStep === 4 && "Threat Frequency & Financial Loss"}
                  {currentStep === 5 && "Assessment Review & Verification"}
                </h1>
                <p className="text-xs text-muted-foreground mt-1">
                  {currentStep === 1 && "Define the operating enterprise context, industry sector, and core business scope."}
                  {currentStep === 2 && "Specify the primary asset at risk, business criticality, exposure, and boundaries."}
                  {currentStep === 3 && "Report active security controls, vulnerability status, and defensive capabilities."}
                  {currentStep === 4 && "Calibrate annual threat frequency, exploit probability, and financial impact parameters."}
                  {currentStep === 5 && "Review your synthesized assessment parameters before calculating quantitative risk."}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span className="font-mono text-xs text-indigo-300 border border-indigo-400/20 bg-indigo-500/10 px-2.5 py-1 rounded-full">
                  Step {currentStep} of 5
                </span>
                <HoldButton
                  type="button"
                  variant="grey"
                  holdDuration={750}
                  holdingLabel="Resetting…"
                  completeLabel="Reset"
                  onHoldComplete={handleReset}
                  className="h-7 min-w-0 px-3 text-xs rounded-full cursor-pointer"
                >
                  Hold to Reset
                </HoldButton>
              </div>
            </div>

            {/* 5-Step Segmented Progress Bar with layoutId glide */}
            <div className="space-y-2">
              <div className="grid grid-cols-5 gap-1.5">
                {[1, 2, 3, 4, 5].map((step) => (
                  <div key={step} className="relative h-1.5 rounded-full bg-white/[0.08] overflow-hidden">
                    {step < currentStep && <div className="h-full w-full bg-indigo-400/50 rounded-full" />}
                    {step === currentStep && (
                      <motion.div
                        layoutId="activeStepBar"
                        transition={{ type: "spring", stiffness: 380, damping: 32 }}
                        className="h-full w-full bg-indigo-400 rounded-full"
                      />
                    )}
                  </div>
                ))}
              </div>
              <div className="flex justify-between font-mono text-[11px] text-muted-foreground px-0.5">
                <span className={currentStep >= 1 ? "text-zinc-200 font-medium" : ""}>1. Organisation</span>
                <span className={currentStep >= 2 ? "text-zinc-200 font-medium" : ""}>2. Asset</span>
                <span className={currentStep >= 3 ? "text-zinc-200 font-medium" : ""}>3. Controls</span>
                <span className={currentStep >= 4 ? "text-zinc-200 font-medium" : ""}>4. Financials</span>
                <span className={currentStep === 5 ? "text-zinc-200 font-medium" : ""}>5. Review</span>
              </div>
            </div>
          </div>
        )}

        {/* Collapsible Contextual Help Area */}
        {showHelp && (
          <div className="rounded-lg border border-primary/20 bg-primary/5 p-4 text-xs space-y-2.5 transition-all">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-semibold text-primary">
                <Info className="size-4" />
                <span>Security & FAIR Methodology Reference</span>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setShowHelp(false)}
                className="h-5 px-1.5 text-[10px] text-muted-foreground"
              >
                Close
              </Button>
            </div>
            <p className="text-muted-foreground leading-relaxed">
              CyberQuant implements the <strong>FAIR (Factor Analysis of Information Risk)</strong> quantitative framework.
              Risk is evaluated as expected annual loss: <code>ALE = LEF × SLE</code>, where <em>LEF</em> (Loss Event Frequency) is the annual breach rate (<code>Threat Event Frequency × Vulnerability Probability</code>), and <em>SLE</em> (Single Loss Expectancy) is the combined direct and indirect cost per incident.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2 pt-1">
              <div className="rounded bg-background/60 p-2 border border-border/50">
                <div className="font-semibold text-foreground">Threat Event Frequency (TEF)</div>
                <div className="text-[11px] text-muted-foreground">Estimated count of malicious attempts per year targeting the asset.</div>
              </div>
              <div className="rounded bg-background/60 p-2 border border-border/50">
                <div className="font-semibold text-foreground">Vulnerability Probability</div>
                <div className="text-[11px] text-muted-foreground">Likelihood (0% to 100%) that an attack attempt succeeds given current controls.</div>
              </div>
              <div className="rounded bg-background/60 p-2 border border-border/50">
                <div className="font-semibold text-foreground">Single Loss Expectancy (SLE)</div>
                <div className="text-[11px] text-muted-foreground">Total direct cleanup + indirect fines/reputational damage per incident.</div>
              </div>
            </div>
          </div>
        )}

        {/* 2-Column Interactive Split Workspace */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-7 space-y-5">
            <AnimatePresence mode="wait" custom={direction}>
              <motion.div
                key={currentStep}
                custom={direction}
                initial={{ opacity: 0, x: direction * 18 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: direction * -18 }}
                transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
              >
        {/* ============================================================== */}
        {/* STEP 1: ORGANISATION PROFILE (UNBOXED ON #04050A)              */}
        {/* ============================================================== */}
        {currentStep === 1 && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Org Name */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Organisation Name <span className="text-zinc-400">*</span>
                  </label>
                  {errors.org_name && <span className="text-[11px] text-zinc-300">{errors.org_name}</span>}
                </div>
                <Input
                  value={data.org_name}
                  onChange={(e) => updateData("org_name", e.target.value)}
                  placeholder="e.g., FinSecure Technologies"
                />
              </div>

              {/* Main Business Asset */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Main Business System / Scope <span className="text-zinc-400">*</span>
                  </label>
                  {errors.main_business_asset && (
                    <span className="text-[11px] text-zinc-300">{errors.main_business_asset}</span>
                  )}
                </div>
                <Input
                  value={data.main_business_asset}
                  onChange={(e) => {
                    updateData("main_business_asset", e.target.value)
                    if (data.asset_name === data.main_business_asset || data.asset_name === DEFAULT_WIZARD_DATA.asset_name) {
                      updateData("asset_name", e.target.value)
                    }
                  }}
                  placeholder="e.g., Customer Core Banking & PII Database"
                />
              </div>
            </div>

            {/* 2-Column Compact Typographic Industry Sector Grid */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-foreground">
                  Industry Sector <span className="text-zinc-400">*</span>
                </label>
                {errors.industry_type && <span className="text-[11px] text-zinc-300">{errors.industry_type}</span>}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {INDUSTRY_PRESETS.map((sector) => {
                  const selected = data.industry_type === sector
                  return (
                    <motion.button
                      key={sector}
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      onClick={() => updateData("industry_type", sector)}
                      className={`flex items-center gap-2.5 rounded-lg border px-3.5 py-2 text-left transition-all duration-150 cursor-pointer ${
                        selected ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full shrink-0 transition-colors ${
                          selected ? "bg-indigo-400" : "bg-zinc-600"
                        }`}
                        aria-hidden="true"
                      />
                      <span className="text-xs font-medium truncate">{sector}</span>
                    </motion.button>
                  )
                })}
              </div>
            </div>

            {/* Business Description */}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-foreground">
                Brief Business Description <span className="text-muted-foreground font-normal">(Optional context)</span>
              </label>
              <Textarea
                rows={2}
                value={data.org_description}
                onChange={(e) => updateData("org_description", e.target.value)}
                placeholder="Briefly describe what your organization does and who you serve..."
                className="text-xs resize-none"
              />
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* STEP 2: CRITICAL ASSET PROFILE & EXPOSURE (UNBOXED)            */}
        {/* ============================================================== */}
        {currentStep === 2 && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Asset Name */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Primary Asset Name <span className="text-zinc-400">*</span>
                  </label>
                  {errors.asset_name && <span className="text-[11px] text-zinc-300">{errors.asset_name}</span>}
                </div>
                <Input
                  value={data.asset_name}
                  onChange={(e) => updateData("asset_name", e.target.value)}
                  placeholder="e.g., Customer Core Banking & PII Database"
                />
              </div>

              {/* Asset Valuation */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Estimated Asset Value ($ USD) <span className="text-zinc-400">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={applyBaselineLossEstimates}
                    className="text-[11px] text-indigo-300 hover:underline cursor-pointer"
                  >
                    Calibrate baselines
                  </button>
                </div>
                <Input
                  type="number"
                  min={1}
                  value={data.asset_value || ""}
                  onChange={(e) => updateData("asset_value", Number(e.target.value))}
                  className="font-mono tabular-nums text-xs"
                />
                {errors.asset_value && <span className="text-[11px] text-zinc-300">{errors.asset_value}</span>}
              </div>
            </div>

            {/* Asset Type Selector (Compact 3-Col / 2-Col) */}
            <div className="space-y-2">
              <label className="text-xs font-medium text-foreground">
                Asset Type <span className="text-zinc-400">*</span>
              </label>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {ASSET_TYPE_PRESETS.map((t) => {
                  const selected = data.asset_type === t
                  return (
                    <motion.button
                      key={t}
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      onClick={() => updateData("asset_type", t)}
                      className={`text-xs px-3 py-2 rounded-lg border text-left transition-all duration-150 cursor-pointer flex items-center gap-2 ${
                        selected ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full shrink-0 ${selected ? "bg-indigo-400" : "bg-zinc-600"}`}
                        aria-hidden="true"
                      />
                      <span className="truncate font-medium">{t}</span>
                    </motion.button>
                  )
                })}
              </div>
            </div>

            {/* Business Criticality */}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-foreground">Business Criticality</label>
              <div className="grid grid-cols-4 gap-2">
                {(["Low", "Medium", "High", "Critical"] as const).map((crit) => (
                  <motion.button
                    key={crit}
                    type="button"
                    whileTap={{ scale: 0.985 }}
                    onClick={() => updateData("business_criticality", crit)}
                    className={`text-xs py-2 rounded-lg border transition-all duration-150 text-center cursor-pointer font-medium ${
                      data.business_criticality === crit ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                    }`}
                  >
                    {crit}
                  </motion.button>
                ))}
              </div>
            </div>

            {/* Exposure Surface */}
            <div className="space-y-2">
              <label className="text-xs font-medium text-foreground">Network &amp; Internet Exposure Surface</label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(
                  [
                    { val: "Internet-facing", label: "Internet-Facing", desc: "Public domain or API." },
                    { val: "Internally accessible", label: "Internally Accessible", desc: "VPN / corporate intranet." },
                    { val: "Isolated / Air-gapped", label: "Isolated / Air-Gapped", desc: "Zero-trust boundary." },
                  ] as const
                ).map((exp) => {
                  const selected = data.internet_exposure === exp.val
                  return (
                    <motion.button
                      key={exp.val}
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      onClick={() => updateData("internet_exposure", exp.val)}
                      className={`flex flex-col text-left px-3.5 py-2.5 rounded-lg border transition-all duration-150 cursor-pointer ${
                        selected ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                      }`}
                    >
                      <span className="text-xs font-semibold text-white">{exp.label}</span>
                      <span className="text-[11px] text-muted-foreground mt-0.5">{exp.desc}</span>
                    </motion.button>
                  )
                })}
              </div>
            </div>

            {/* Public Endpoint Scope */}
            {data.internet_exposure === "Internet-facing" && (
              <div className="border-t border-white/[0.06] pt-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-white">Public Endpoint Scope</label>
                  {errors.public_fqdn_or_endpoint && (
                    <span className="text-[10px] text-zinc-300">{errors.public_fqdn_or_endpoint}</span>
                  )}
                </div>
                <Input
                  value={data.public_fqdn_or_endpoint}
                  onChange={(e) => updateData("public_fqdn_or_endpoint", e.target.value)}
                  placeholder="e.g. api.finsecure.com or portal.myorg.io"
                  className="text-xs font-mono"
                />
                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    id="api-gateway-check"
                    checked={data.has_api_or_third_party_gateway}
                    onChange={(e) => updateData("has_api_or_third_party_gateway", e.target.checked)}
                    className="size-3.5 rounded border-indigo-400/30 accent-indigo-400"
                  />
                  <label htmlFor="api-gateway-check" className="text-xs text-zinc-300 cursor-pointer">
                    Includes third-party APIs, webhooks, or external integration endpoints
                  </label>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ============================================================== */}
        {/* STEP 3: SECURITY POSTURE & CONTROL HYGIENE (UNBOXED)           */}
        {/* ============================================================== */}
        {currentStep === 3 && (
          <div className="space-y-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-foreground">Defensive Controls</span>
              <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
                {Object.values(data.security_controls).filter(Boolean).length} of 5 Active
              </span>
            </div>

            {/* Unified Compact Hairline Controls List */}
            <div className="rounded-xl border border-indigo-400/15 divide-y divide-indigo-400/15 bg-white/[0.02] overflow-hidden">
              {SECURITY_CONTROLS_META.map((ctrl) => {
                const isEnabled = data.security_controls[ctrl.id]
                return (
                  <div
                    key={ctrl.id}
                    onClick={() => toggleControl(ctrl.id)}
                    className={`flex items-center justify-between gap-4 px-3.5 py-2.5 transition-colors duration-150 cursor-pointer ${
                      isEnabled ? "bg-indigo-500/[0.08]" : "hover:bg-white/[0.03]"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-white">{ctrl.label}</div>
                      <p className="text-[11px] text-muted-foreground mt-0.5 line-clamp-1">
                        {ctrl.description}
                      </p>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={isEnabled}
                      aria-label={`Toggle ${ctrl.label}`}
                      onClick={(e) => {
                        e.stopPropagation()
                        toggleControl(ctrl.id)
                      }}
                      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors cursor-pointer ${
                        isEnabled ? "border-indigo-400/60 bg-indigo-500" : "border-white/15 bg-white/[0.08]"
                      }`}
                    >
                      <motion.span
                        layout
                        transition={{ type: "spring", stiffness: 500, damping: 32 }}
                        className={`inline-block size-3.5 rounded-full bg-white ${
                          isEnabled ? "translate-x-4" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                )
              })}
            </div>

            {/* Vulnerabilities & Scanner Findings */}
            <div className="border-t border-white/[0.06] pt-4 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <label className="text-xs font-medium text-foreground">
                    Known Vulnerabilities or Scanner Findings?
                  </label>
                  <p className="text-[11px] text-muted-foreground mt-0.5">
                    Penetration test or scanner CVEs and configuration flaws.
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.985 }}
                    onClick={() => updateData("has_known_vulnerabilities", false)}
                    className={`text-xs px-3 py-1.5 rounded-lg border transition-all duration-150 cursor-pointer ${
                      !data.has_known_vulnerabilities ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                    }`}
                  >
                    No Findings
                  </motion.button>
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.985 }}
                    onClick={() => updateData("has_known_vulnerabilities", true)}
                    className={`text-xs px-3 py-1.5 rounded-lg border transition-all duration-150 cursor-pointer ${
                      data.has_known_vulnerabilities ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                    }`}
                  >
                    Yes, Reported
                  </motion.button>
                </div>
              </div>

              {data.has_known_vulnerabilities && (
                <div className="border-t border-white/[0.06] pt-3 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-white">Vulnerability Details &amp; Severity</span>
                    <div className="flex items-center gap-1.5">
                      {(["Low", "Medium", "High", "Critical"] as const).map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          onClick={() => updateData("scanner_finding_severity", sev)}
                          className={`text-[11px] px-2.5 py-1 rounded-md border transition-all cursor-pointer ${
                            data.scanner_finding_severity === sev ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                          }`}
                        >
                          {sev}
                        </button>
                      ))}
                    </div>
                  </div>
                  <Textarea
                    rows={2}
                    value={data.known_vulnerabilities_details}
                    onChange={(e) => updateData("known_vulnerabilities_details", e.target.value)}
                    placeholder="e.g., Unpatched OpenSSL CVE-2023-3817, legacy auth endpoints..."
                    className="text-xs resize-none"
                  />
                  {errors.known_vulnerabilities_details && (
                    <span className="text-[10px] text-zinc-300">{errors.known_vulnerabilities_details}</span>
                  )}
                </div>
              )}
            </div>

            {/* Recent Incident History */}
            <div className="space-y-2 border-t border-white/[0.06] pt-4">
              <label className="text-xs font-medium text-foreground">
                Recent Threat or Incident History (Past 24 Months)
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(
                  [
                    "None in past 24m",
                    "Minor probe / thwarted",
                    "Active incident or breach within 12m",
                  ] as const
                ).map((inc) => (
                  <motion.button
                    key={inc}
                    type="button"
                    whileTap={{ scale: 0.985 }}
                    onClick={() => updateData("recent_incident_history", inc)}
                    className={`text-xs py-2 px-3 rounded-lg border text-left transition-all duration-150 cursor-pointer ${
                      data.recent_incident_history === inc ? ACTIVE_TILE_CLASS : INACTIVE_TILE_CLASS
                    }`}
                  >
                    {inc}
                  </motion.button>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* STEP 4: THREAT & FINANCIAL IMPACT (TIGHT 2-COL, NO INNER BOXES)*/}
        {/* ============================================================== */}
        {currentStep === 4 && (
          <div className="space-y-4">
            {/* Row 1: TEF & Vulnerability Probability */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 border-b border-white/[0.06] pb-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Threat Event Frequency (TEF) <span className="text-zinc-400">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={applyBaselineTEF}
                    className="text-[10px] text-indigo-300 hover:underline cursor-pointer"
                  >
                    Estimate
                  </button>
                </div>
                <input
                  type="range"
                  min={0}
                  max={50}
                  step={0.1}
                  value={Math.min(50, Number(data.threat_event_frequency || 0))}
                  onChange={(e) => {
                    updateData("threat_event_frequency", Number(e.target.value))
                    updateData("tef_is_estimated", false)
                  }}
                  aria-label="Threat Event Frequency slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <div className="flex items-center gap-2">
                  <Input
                    type="number"
                    step={0.1}
                    min={0}
                    value={data.threat_event_frequency}
                    onChange={(e) => {
                      updateData("threat_event_frequency", Number(e.target.value))
                      updateData("tef_is_estimated", false)
                    }}
                    className="font-mono tabular-nums text-xs h-8 w-28"
                  />
                  <span className="text-[11px] text-muted-foreground">attempts / yr</span>
                </div>
                {errors.threat_event_frequency && (
                  <span className="text-[10px] text-zinc-300">{errors.threat_event_frequency}</span>
                )}
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Vulnerability Probability <span className="text-zinc-400">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={applyBaselineVulnProb}
                    className="text-[10px] text-indigo-300 hover:underline cursor-pointer"
                  >
                    From Step 3
                  </button>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.01}
                  value={Math.min(1, Math.max(0, Number(data.vulnerability_probability || 0)))}
                  onChange={(e) => {
                    updateData("vulnerability_probability", Number(e.target.value))
                    updateData("vuln_is_estimated", false)
                  }}
                  aria-label="Vulnerability Probability slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <div className="flex items-center gap-2">
                  <Input
                    type="number"
                    step={0.01}
                    min={0}
                    max={1}
                    value={data.vulnerability_probability}
                    onChange={(e) => {
                      updateData("vulnerability_probability", Number(e.target.value))
                      updateData("vuln_is_estimated", false)
                    }}
                    className="font-mono tabular-nums text-xs h-8 w-28"
                  />
                  <span className="text-[11px] font-mono tabular-nums text-indigo-300">
                    {(data.vulnerability_probability * 100).toFixed(0)}% chance
                  </span>
                </div>
                {errors.vulnerability_probability && (
                  <span className="text-[10px] text-zinc-300">{errors.vulnerability_probability}</span>
                )}
              </div>
            </div>

            {/* Row 2: Direct Loss & Indirect Loss */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 border-b border-white/[0.06] pb-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-foreground">
                    Direct Loss ($ USD) <span className="text-zinc-400">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={applyBaselineLossEstimates}
                    className="text-[10px] text-indigo-300 hover:underline cursor-pointer"
                  >
                    From asset value
                  </button>
                </div>
                <input
                  type="range"
                  min={0}
                  max={2000000}
                  step={10000}
                  value={Math.min(2000000, Number(data.direct_loss || 0))}
                  onChange={(e) => {
                    updateData("direct_loss", Number(e.target.value))
                    updateData("direct_loss_is_estimated", false)
                  }}
                  aria-label="Direct Loss slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <Input
                  type="number"
                  min={0}
                  value={data.direct_loss}
                  onChange={(e) => {
                    updateData("direct_loss", Number(e.target.value))
                    updateData("direct_loss_is_estimated", false)
                  }}
                  className="font-mono tabular-nums text-xs h-8"
                />
                {errors.direct_loss && <span className="text-[10px] text-zinc-300">{errors.direct_loss}</span>}
              </div>

              <div className="space-y-2">
                <label className="text-xs font-medium text-foreground block">
                  Indirect Loss ($ USD) <span className="text-zinc-400">*</span>
                </label>
                <input
                  type="range"
                  min={0}
                  max={2000000}
                  step={10000}
                  value={Math.min(2000000, Number(data.indirect_loss || 0))}
                  onChange={(e) => {
                    updateData("indirect_loss", Number(e.target.value))
                    updateData("indirect_loss_is_estimated", false)
                  }}
                  aria-label="Indirect Loss slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <Input
                  type="number"
                  min={0}
                  value={data.indirect_loss}
                  onChange={(e) => {
                    updateData("indirect_loss", Number(e.target.value))
                    updateData("indirect_loss_is_estimated", false)
                  }}
                  className="font-mono tabular-nums text-xs h-8"
                />
                {errors.indirect_loss && <span className="text-[10px] text-zinc-300">{errors.indirect_loss}</span>}
              </div>
            </div>

            {/* Row 3: Proposed Budget & Target Mitigated Probability */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pb-2">
              <div className="space-y-2">
                <label className="text-xs font-medium text-foreground block">
                  Proposed Security Budget ($ USD)
                </label>
                <input
                  type="range"
                  min={0}
                  max={500000}
                  step={5000}
                  value={Math.min(500000, Number(data.proposed_security_cost || 0))}
                  onChange={(e) => updateData("proposed_security_cost", Number(e.target.value))}
                  aria-label="Proposed Security Budget slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <Input
                  type="number"
                  min={0}
                  value={data.proposed_security_cost}
                  onChange={(e) => updateData("proposed_security_cost", Number(e.target.value))}
                  className="font-mono tabular-nums text-xs h-8"
                />
              </div>

              <div className="space-y-2">
                <label className="text-xs font-medium text-foreground block">
                  Target Mitigated Vuln. Probability (0.0–1.0)
                </label>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.01}
                  value={Math.min(1, Math.max(0, Number(data.mitigated_vulnerability_probability || 0)))}
                  onChange={(e) => updateData("mitigated_vulnerability_probability", Number(e.target.value))}
                  aria-label="Target Mitigated Vulnerability Probability slider"
                  className="w-full accent-indigo-400 cursor-pointer"
                />
                <Input
                  type="number"
                  step={0.01}
                  min={0}
                  max={1}
                  value={data.mitigated_vulnerability_probability}
                  onChange={(e) => updateData("mitigated_vulnerability_probability", Number(e.target.value))}
                  className="font-mono tabular-nums text-xs h-8"
                />
              </div>
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* STEP 5: ASSESSMENT REVIEW SCREEN (UNBOXED HAIRLINE SUMMARY)    */}
        {/* ============================================================== */}
        {currentStep === 5 && (
          <div className="divide-y divide-indigo-400/15 text-xs">
            {/* Section 1: Organisation & Asset */}
            <div className="pb-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-medium text-white">Organisation &amp; Asset</span>
                <button
                  type="button"
                  onClick={() => goToStep(1)}
                  className="text-[11px] text-indigo-300 hover:underline cursor-pointer"
                >
                  Edit
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Organisation</span>
                  <span className="text-zinc-100 font-medium">{data.org_name}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Industry</span>
                  <span className="text-zinc-200 truncate max-w-[180px]">{data.industry_type}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Asset</span>
                  <span className="text-zinc-100 font-medium">{data.asset_name}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Valuation</span>
                  <span className="font-mono tabular-nums text-zinc-100">
                    {formatCurrency(data.asset_value, currency)}
                  </span>
                </div>
              </div>
            </div>

            {/* Section 2: Criticality & Exposure */}
            <div className="py-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-medium text-white">Criticality &amp; Exposure</span>
                <button
                  type="button"
                  onClick={() => goToStep(2)}
                  className="text-[11px] text-indigo-300 hover:underline cursor-pointer"
                >
                  Edit
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Criticality</span>
                  <span className="font-mono text-zinc-100">{data.business_criticality}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Exposure</span>
                  <span className="text-zinc-100">{data.internet_exposure}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Asset Type</span>
                  <span className="text-zinc-200">{data.asset_type}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Incident History</span>
                  <span className="text-zinc-200 truncate max-w-[180px]">{data.recent_incident_history}</span>
                </div>
              </div>
            </div>

            {/* Section 3: Security Controls */}
            <div className="py-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-medium text-white">Security Controls &amp; Findings</span>
                <button
                  type="button"
                  onClick={() => goToStep(3)}
                  className="text-[11px] text-indigo-300 hover:underline cursor-pointer"
                >
                  Edit
                </button>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-300">
                {SECURITY_CONTROLS_META.map((ctrl) => (
                  <span key={ctrl.id} className="font-mono">
                    {ctrl.label}:{" "}
                    <strong className={data.security_controls[ctrl.id] ? "text-white" : "text-zinc-500"}>
                      {data.security_controls[ctrl.id] ? "On" : "Off"}
                    </strong>
                  </span>
                ))}
              </div>
              <div className="text-[11px] text-muted-foreground">
                Reported Vulnerabilities:{" "}
                <span className="text-zinc-200">
                  {data.has_known_vulnerabilities
                    ? `${data.scanner_finding_severity} — ${data.known_vulnerabilities_details}`
                    : "None reported"}
                </span>
              </div>
            </div>

            {/* Section 4: Threat & Financial Parameters */}
            <div className="py-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-medium text-white">Threat &amp; Financial Parameters</span>
                <button
                  type="button"
                  onClick={() => goToStep(4)}
                  className="text-[11px] text-indigo-300 hover:underline cursor-pointer"
                >
                  Edit
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Threat Frequency (TEF)</span>
                  <span className="font-mono tabular-nums text-zinc-100">
                    {data.threat_event_frequency.toFixed(2)} / yr
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Vulnerability Prob.</span>
                  <span className="font-mono tabular-nums text-zinc-100">
                    {(data.vulnerability_probability * 100).toFixed(1)}%
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Direct Loss</span>
                  <span className="font-mono tabular-nums text-zinc-100">
                    {formatCurrency(data.direct_loss, currency)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Indirect Loss</span>
                  <span className="font-mono tabular-nums text-zinc-100">
                    {formatCurrency(data.indirect_loss, currency)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Proposed Budget</span>
                  <span className="font-mono tabular-nums text-indigo-300 font-medium">
                    {formatCurrency(data.proposed_security_cost, currency)}
                  </span>
                </div>
              </div>
            </div>

            {/* Action Row */}
            <div className="pt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="text-[11px] text-muted-foreground font-mono tabular-nums">
                LEF {(data.threat_event_frequency * data.vulnerability_probability).toFixed(2)}/yr · SLE{" "}
                {formatCurrency(data.direct_loss + data.indirect_loss, currency)}
              </div>
              <Button
                type="button"
                onClick={handleConfirmAndCalculate}
                className="rounded-full bg-white px-6 font-medium text-zinc-950 hover:bg-zinc-200 cursor-pointer"
              >
                Calculate Quantitative Risk
                <ArrowRight className="ml-1.5 size-4" />
              </Button>
            </div>
          </div>
        )}
              </motion.div>
            </AnimatePresence>
        {/* ============================================================== */}
        {currentStep === 6 && (
          <Card className="border-border shadow-md">
            <CardContent className="py-12 px-6 flex flex-col items-center justify-center text-center space-y-6">
              {calculationError ? (
                /* Calculation Error State */
                <div className="space-y-4 max-w-lg">
                  <div className="p-3 rounded-full bg-destructive/10 text-destructive mx-auto w-fit">
                    <ShieldAlert className="size-8" />
                  </div>
                  <div className="space-y-1">
                    <h3 className="text-base font-semibold text-destructive">Risk Engine Quantification Failed</h3>
                    <p className="text-xs text-muted-foreground leading-relaxed">{calculationError}</p>
                  </div>
                  <div className="flex items-center justify-center gap-3 pt-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setCurrentStep(5)}
                    >
                      <ArrowLeft className="mr-1.5 size-4" />
                      Back to Review
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      onClick={handleConfirmAndCalculate}
                    >
                      <RotateCcw className="mr-1.5 size-4" />
                      Retry Calculation
                    </Button>
                  </div>
                </div>
              ) : (
                /* Calculating Active State */
                <div className="space-y-5 max-w-md w-full">
                  <div className="relative mx-auto w-fit">
                    <div className="size-16 rounded-full border-4 border-primary/20 border-t-primary animate-spin" />
                    <div className="absolute inset-0 flex items-center justify-center">
                      <BrainCircuit className="size-6 text-primary animate-pulse" />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <h3 className="text-sm font-semibold text-foreground">
                      Quantifying Financial Cyber Risk
                    </h3>
                    <p className="text-xs text-muted-foreground font-mono">
                      {calcStatusMessage}
                    </p>
                  </div>

                  {/* Real progress track */}
                  <div className="space-y-1.5 w-full">
                    <div className="h-2 w-full bg-secondary rounded-full overflow-hidden">
                      <div
                        className="h-full bg-primary transition-all duration-300 ease-out"
                        style={{ width: `${calcProgressPercent}%` }}
                      />
                    </div>
                    <div className="flex justify-between text-[11px] text-muted-foreground font-mono">
                      <span>FAIR Engine (FastAPI 8000)</span>
                      <span>{calcProgressPercent}%</span>
                    </div>
                  </div>

                  <div className="rounded-lg bg-card border p-3 text-left space-y-1 text-[11px] text-muted-foreground">
                    <div className="flex items-center gap-1.5 text-foreground font-medium">
                      <Shield className="size-3.5 text-primary" />
                      <span>Deterministic Calculations in Progress:</span>
                    </div>
                    <p>• Single Loss Expectancy (SLE) = Direct Loss + Indirect Loss</p>
                    <p>• Loss Event Frequency (LEF) = Threat Frequency × Vulnerability Probability</p>
                    <p>• Annual Loss Expectancy (ALE) = LEF × SLE</p>
                    <p>• Net Security ROI = (Risk Reduction - Investment Cost) / Investment Cost</p>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Wizard Navigation Footer (Steps 1 to 4) */}
        {currentStep <= 4 && (
          <div className="flex items-center justify-between border-t border-indigo-400/15 pt-4">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={currentStep === 1}
              onClick={handleBack}
              className="text-xs rounded-full cursor-pointer"
            >
              <ArrowLeft className="mr-1.5 size-3.5" />
              Previous Step
            </Button>

            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => navigate("landing")}
                className="text-xs text-muted-foreground cursor-pointer"
              >
                Cancel
              </Button>

              <Button
                type="button"
                size="sm"
                onClick={handleNext}
                className="rounded-full bg-white px-6 text-xs font-medium text-zinc-950 hover:bg-zinc-200 cursor-pointer"
              >
                Next
                <ArrowRight className="ml-1.5 size-3.5" />
              </Button>
            </div>
          </div>
        )}
          </div>

          {/* Right 5 Columns: Sticky Live FAIR Calibration Rail (ONLY Luminous Glass Surface) */}
          <div
            className="lg:col-span-5 lg:sticky lg:top-6 rounded-2xl border border-indigo-400/25 overflow-hidden divide-y divide-indigo-400/15 [&>aside]:border-0 [&>aside]:bg-transparent"
            style={LUMINOUS_PANEL_STYLE}
          >
            {(() => {
              const activeCtrls = Object.values(data.security_controls).filter(Boolean).length
              const derivedVuln = Math.min(
                0.95,
                Math.max(0.08, 0.12 + (5 - activeCtrls) * 0.13 + (data.has_known_vulnerabilities ? 0.15 : 0)),
              )
              const liveVuln = currentStep >= 4 ? data.vulnerability_probability : derivedVuln
              const liveLef = Number(data.threat_event_frequency || 0) * Number(liveVuln || 0)
              const liveSle = Number(data.direct_loss || 0) + Number(data.indirect_loss || 0)
              const liveAle = liveLef * liveSle
              const normAle = Math.min(1, Math.max(0.08, liveAle / 1500000))
              const curveY1 = 54 - Math.round(normAle * 42)
              const curveY2 = 54 - Math.round(normAle * 26)
              const curvePath = `M 0 54 C 70 ${curveY1}, 160 ${curveY2}, 260 54`
              const areaPath = `${curvePath} L 260 60 L 0 60 Z`

              return (
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] uppercase tracking-widest text-indigo-300/80">
                      LIVE LOSS EXPOSURE CURVE
                    </span>
                    <motion.span
                      key={`${Math.round(liveAle)}`}
                      initial={{ opacity: 0.4, y: 3 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.2 }}
                      className="font-mono text-xs font-semibold tabular-nums text-white"
                    >
                      {formatCurrency(liveAle, currency)} / yr
                    </motion.span>
                  </div>

                  <svg viewBox="0 0 260 60" className="w-full h-14 overflow-visible" aria-hidden="true">
                    <defs>
                      <linearGradient id="fairCurveFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="rgba(129, 140, 248, 0.35)" />
                        <stop offset="100%" stopColor="rgba(129, 140, 248, 0.0)" />
                      </linearGradient>
                    </defs>
                    <motion.path
                      animate={{ d: areaPath }}
                      transition={{ type: "spring", stiffness: 180, damping: 24 }}
                      fill="url(#fairCurveFill)"
                    />
                    <motion.path
                      animate={{ d: curvePath }}
                      transition={{ type: "spring", stiffness: 180, damping: 24 }}
                      fill="none"
                      stroke="#818CF8"
                      strokeWidth="2"
                      strokeLinecap="round"
                    />
                  </svg>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span className="text-muted-foreground">Breach Susceptibility</span>
                      <motion.span
                        key={`${Math.round(liveVuln * 100)}`}
                        initial={{ opacity: 0.5 }}
                        animate={{ opacity: 1 }}
                        className="tabular-nums text-indigo-300"
                      >
                        {(liveVuln * 100).toFixed(0)}%
                      </motion.span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-white/[0.08] overflow-hidden">
                      <motion.div
                        animate={{ width: `${Math.round(liveVuln * 100)}%` }}
                        transition={{ type: "spring", stiffness: 220, damping: 26 }}
                        className="h-full rounded-full bg-indigo-400"
                      />
                    </div>
                  </div>
                </div>
              )
            })()}
            <FairCalibrationRail currentStep={currentStep} data={data} currency={currency} />
          </div>
        </div>
      </div>
    </div>
  )
}
