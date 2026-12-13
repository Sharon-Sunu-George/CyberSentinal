"use client"

import { useState } from "react"
import {
  AlertCircle,
  ArrowLeft,
  BrainCircuit,
  FileCode,
  FileSpreadsheet,
  FileText,
  ImageIcon,
  RotateCcw,
  Shield,
  ShieldCheck,
  Upload,
  UploadCloud,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { DashboardCard, DetailHeader, DetailTag } from "@/components/watermelon/capitalio-dashboard/components/capitalio/shared"
import { useAppState } from "@/components/app/app-state"
import { apiClient } from "@/lib/api-client"

export function ReportUploadView() {
  const { navigate, importScannerReport } = useAppState()
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [progressPercent, setProgressPercent] = useState(20)
  const [statusMessage, setStatusMessage] = useState("Connecting to FastAPI backend...")
  const [error, setError] = useState<string | null>(null)

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] || null
    setError(null)

    if (file) {
      const validExtensions = [".json", ".csv", ".txt", ".docx", ".pdf", ".png", ".jpg", ".jpeg"]
      const fileNameLower = file.name.toLowerCase()
      const hasValidExt = validExtensions.some((ext) => fileNameLower.endsWith(ext))

      if (!hasValidExt) {
        setError(
          "Invalid file format. Supported formats: Structured CSV, JSON, TXT, Word (.docx), PDF (text/scanned), and Images (.png, .jpg, .jpeg)."
        )
        setSelectedFile(null)
        return
      }

      if (file.size > 25 * 1024 * 1024) {
        setError("File size exceeds allowable limit of 25MB.")
        setSelectedFile(null)
        return
      }

      if (file.size === 0) {
        setError("Uploaded file is empty (0 bytes).")
        setSelectedFile(null)
        return
      }

      setSelectedFile(file)
    }
  }

  const handleAnalyze = async () => {
    if (!selectedFile) {
      setError("Please select a document or report before submitting.")
      return
    }
    setError(null)
    setIsAnalyzing(true)
    setProgressPercent(25)
    setStatusMessage("Uploading document to FastAPI ingestion endpoint (port 8000)...")

    try {
      // Send document to FastAPI /api/v1/reports/upload endpoint
      const result = await apiClient.uploadReport(selectedFile)
      setProgressPercent(80)
      setStatusMessage("Extracting findings & evaluating deterministic FAIR metrics...")
      
      // Ingest the parsed findings into the global app state and calculate risk
      importScannerReport(result)
      setProgressPercent(100)
      
      // Navigate directly to the Executive Overview dashboard with latest report data
      navigate("overview")
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err)
      setError(`Processing failed: ${msg}. Please verify document formatting and ensure FastAPI is reachable on port 8000.`)
      setIsAnalyzing(false)
    }
  }

  const handleReset = () => {
    setSelectedFile(null)
    setError(null)
  }

  return (
    <div className="capitalio-dashboard flex min-h-svh w-full flex-col bg-background text-foreground">
      {/* Top Header Bar */}
      <header className="mx-auto flex h-16 w-full max-w-4xl items-center justify-between border-b border-border/80 px-4 md:px-6">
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
          <ShieldCheck className="size-4 text-primary" />
          <span className="text-xs font-semibold text-foreground">CyberSentinel AI</span>
          <span className="text-xs text-muted-foreground hidden sm:inline">· Document Intelligence</span>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => navigate("overview")}
          className="h-8 text-xs cursor-pointer"
        >
          Executive Overview
        </Button>
      </header>

      <div className="mx-auto flex w-full max-w-4xl flex-col gap-6 px-4 py-8 md:px-6">
        <div className="flex flex-col gap-1 border-b border-indigo-400/15 pb-5">
          <span className="font-mono text-[11px] uppercase tracking-widest text-indigo-300/80">
            DOCUMENT INTELLIGENCE // INGESTION
          </span>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Security Scanner &amp; Document Ingestion
          </h1>
          <p className="text-xs text-muted-foreground max-w-2xl leading-relaxed">
            Upload vulnerability scan results, penetration testing documents, or compliance audits to ingest live findings directly into the Executive Overview dashboard.
          </p>
        </div>

      {/* Single Primary Luminous Glass Surface */}
      <div className="rounded-2xl border border-indigo-400/20 bg-[#080A14]/90 divide-y divide-indigo-400/15 overflow-hidden">
        {/* Supported Formats Inline Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-indigo-400/15 text-xs">
          <div className="p-3.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-emerald-400 block">CSV &amp; JSON</span>
            <span className="text-[11px] text-muted-foreground mt-0.5 block">FAIR &amp; Vuln tables</span>
          </div>
          <div className="p-3.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-indigo-300 block">TXT &amp; DOCX</span>
            <span className="text-[11px] text-muted-foreground mt-0.5 block">Word &amp; Pentest notes</span>
          </div>
          <div className="p-3.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-rose-400 block">PDF Reports</span>
            <span className="text-[11px] text-muted-foreground mt-0.5 block">Vector &amp; Scanned</span>
          </div>
          <div className="p-3.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-amber-400 block">PNG / JPG</span>
            <span className="text-[11px] text-muted-foreground mt-0.5 block">Tesseract OCR</span>
          </div>
        </div>

        {/* Upload Drop Zone */}
        <div className="px-6 py-4 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-medium text-white">
              {isAnalyzing ? "Ingesting & Quantifying Document" : "Select or Drop Document"}
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              {isAnalyzing
                ? "Running deterministic FAIR quantification engine on extracted findings."
                : "Up to 25MB · Treated as untrusted data without execution"}
            </p>
          </div>
          <span className="font-mono text-[11px] text-indigo-300 border border-indigo-400/20 bg-indigo-500/10 px-2.5 py-1 rounded-full shrink-0">
            Max 25MB
          </span>
        </div>
        <div className="p-6">
          {isAnalyzing ? (
            /* Calculating Active State - Quantifying Financial Cyber Risk */
            <div className="flex flex-col items-center justify-center py-10 px-4 space-y-5 max-w-md mx-auto text-center">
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
                  {statusMessage}
                </p>
              </div>

              {/* Real progress track */}
              <div className="space-y-1.5 w-full">
                <div className="h-2 w-full bg-secondary rounded-full overflow-hidden">
                  <div
                    className="h-full bg-primary transition-all duration-300 ease-out"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
                <div className="flex justify-between text-[11px] text-muted-foreground font-mono">
                  <span>FAIR Engine (FastAPI 8000)</span>
                  <span>{progressPercent}%</span>
                </div>
              </div>

              <div className="rounded-lg bg-card border p-3 text-left space-y-1 text-[11px] text-muted-foreground w-full">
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
          ) : (
            <div className="rounded-lg border-2 border-dashed border-border bg-card/50 p-8 text-center transition-colors hover:border-primary/50">
              <input
                type="file"
                id="report-upload-input"
                className="hidden"
                onChange={handleFileChange}
                accept=".pdf,.json,.csv,.xlsx,.txt,.docx,.png,.jpg,.jpeg"
              />
              <label
                htmlFor="report-upload-input"
                className="flex flex-col items-center justify-center cursor-pointer gap-3"
              >
                <div className="flex size-12 items-center justify-center rounded-full bg-primary/10 text-primary">
                  <Upload className="size-6" />
                </div>
                <div className="space-y-1">
                  <p className="text-sm font-medium text-foreground">
                    Click to select a document or drag & drop
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Accepts structured scan exports, audit documents, or camera/screenshot images
                  </p>
                </div>
              </label>

              {/* Selected File Details & Upload Action */}
              {selectedFile && (
                <div className="mt-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-md border bg-muted/40 px-4 py-3 text-left">
                  <div className="flex items-center gap-3">
                    <FileText className="size-5 text-primary shrink-0" />
                    <div>
                      <p className="text-xs font-medium text-foreground truncate max-w-xs sm:max-w-md">
                        {selectedFile.name}
                      </p>
                      <p className="text-[11px] text-muted-foreground font-mono">
                        {(selectedFile.size / 1024).toFixed(1)} KB · {selectedFile.type || "Document"}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={handleReset}
                      disabled={isAnalyzing}
                      className="text-xs text-muted-foreground"
                    >
                      <RotateCcw className="size-3.5 mr-1" />
                      Clear
                    </Button>
                    <Button
                      size="sm"
                      onClick={handleAnalyze}
                      disabled={isAnalyzing}
                      className="shrink-0"
                    >
                      Upload & Scan Document
                    </Button>
                  </div>
                </div>
              )}

              {error && (
                <div className="mt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-destructive text-left rounded-md bg-destructive/10 p-3 border border-destructive/20">
                  <div className="flex items-center gap-2">
                    <AlertCircle className="size-4 shrink-0" />
                    <span>{error}</span>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={handleAnalyze}
                    disabled={!selectedFile || isAnalyzing}
                    className="h-7 text-xs border-destructive/30 hover:bg-destructive/20 self-start sm:self-auto"
                  >
                    Retry Upload
                  </Button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
      </div>
    </div>
  )
}
