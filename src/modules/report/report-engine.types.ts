/**
 * Report Engine Types — ADStrike
 *
 * Request and result contracts for ReportEngineService.
 *
 * Defines the complete structured JSON report output format.
 */

import type { RiskLevel, ValidatedPathResult } from '../assess/assessment-engine.types.js';
import type { Finding, Chain } from '../assess/adstrike-data.service.js';
import type { MappedTechnique } from '../mitre/mitre-mapper.types.js';
import type { AttackGraph } from '../attack-graph/attack-graph.types.js';
import type { RemediationRecommendation } from '../remediation/remediation-engine.types.js';

// =============================================================================
// Executive Summary
// =============================================================================

export interface ReportExecutiveSummary {
  /** The title of the assessment report, e.g. "CORP.LOCAL Enterprise AD Red Team" */
  title: string;
  /** Unique assessment identifier */
  assessmentId: string;
  /** The target domain scope, e.g. "CORP.LOCAL" */
  scope: string;
  /** Who authorized this assessment */
  authorizedBy: string;
  /** The status of the assessment */
  status: string;
  /** Assessment started timestamp */
  startedAt: string | null;
  /** Assessment completed timestamp */
  completedAt: string | null;
  /** High-level risk headline, e.g. "Overall business risk: CRITICAL (96/100)" */
  headline: string;
  /** Key metric counts for quick stats */
  keyMetrics: {
    assetsDiscovered: number;
    exploitablePaths: number;
    findingsCount: number;
    criticalFindings: number;
    highFindings: number;
    mitreTechniquesCount: number;
    escalationChainLength: number;
    chainRisk: string;
  };
  /** Summary list of the top risk findings */
  topRisks: Array<{
    id: string;
    title: string;
    severity: string;
    cvss: number;
    assetId: string;
    hostname: string;
  }>;
  /** Summary of findings and live paths */
  attackNarrative: string;
  /** Overall prioritised remediation highlight */
  remediationOutlook: string;

  "Users": number;
  "Groups": number;
  "Computers": number;
  "Domain Controllers": number;
  "Total Assets": number;
  "Critical Findings": number;
  "High Findings": number;
  "Medium Findings": number;
  "Risk Score": number;
  "Validated Attack Paths": number;
  "MITRE ATT&CK Summary": string;
  "Top Recommendations": RemediationRecommendation[];
}

// =============================================================================
// Technical Findings
// =============================================================================

export interface ReportTechnicalFinding extends Finding {
  /** The hostname of the affected asset */
  hostname: string;
}

// =============================================================================
// MITRE Mapping
// =============================================================================

export interface ReportMitreMapping {
  /** Total number of unique techniques mapped */
  techniqueCount: number;
  /** Number of techniques resolved against the catalogue */
  resolvedCount: number;
  /** Tactics observed in this assessment */
  tacticCoverage: string[];
  /** Detailed resolved technique records */
  techniques: MappedTechnique[];
}

// =============================================================================
// Attack Paths & Graph
// =============================================================================

export interface ReportAttackPaths {
  /** Total count of assets with validated attack paths */
  validatedPathCount: number;
  /** Count of validated paths that are live/exploitable */
  exploitablePathCount: number;
  /** Detailed validated path results per asset */
  validatedPaths: ValidatedPathResult[];
  /** Correlated end-to-end chain nodes/edges if found */
  correlatedChain: Chain | null;
  /** Fully assembled visualization-independent attack graph */
  attackGraph: AttackGraph;
}

// =============================================================================
// Risk Summary
// =============================================================================

export interface BusinessRiskDetail {
  /** Computed overall business risk score (0-100) */
  score: number;
  /** Derived risk level (critical/high/medium/low) */
  level: RiskLevel;
  /** Explanation narrative of the computed risk */
  narrative: string;
  /** Breakdown of finding counts by severity */
  findingDistribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  /** Discovery statistics */
  assetCount: number;
  /** List of discovered assets with individual risk scores */
  assets: Array<{
    id: string;
    hostname: string;
    type: string;
    riskLevel: string;
    riskScore: number;
    findingCount: number;
  }>;
}

// =============================================================================
// Remediation Plan
// =============================================================================

export interface ReportRemediationPlan {
  /** Number of findings that have actionable remediations */
  totalFindingsWithRemediation: number;
  /** Prioritized recommendation count breakdown */
  p0Count: number;
  p1Count: number;
  p2Count: number;
  p3Count: number;
  /** Executive summary for the remediation approach */
  executiveSummary: string;
  /** Scored and prioritized recommendations (P0 first, then by priority score) */
  recommendations: RemediationRecommendation[];
}

// =============================================================================
// Complete Report Container
// =============================================================================

export interface AssessmentReport {
  assessmentId: string;
  scope: string;
  generatedAt: string;
  executiveSummary: ReportExecutiveSummary;
  riskSummary: BusinessRiskDetail;
  technicalFindings: ReportTechnicalFinding[];
  mitreMapping: ReportMitreMapping;
  attackPaths: ReportAttackPaths;
  remediationPlan: ReportRemediationPlan;
}

// =============================================================================
// Request parameters
// =============================================================================

export interface ReportGenerateRequest {
  assessmentId: string;
  scope?: string;
  type?: string;
  /** Minimum priority for remediation inclusion (defaults to 'P3') */
  minimumRemediationPriority?: 'P0' | 'P1' | 'P2' | 'P3';
}
