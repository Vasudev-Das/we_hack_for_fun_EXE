/**
 * Assessment Provider Interface — ADStrike
 *
 * Single source of truth for:
 *   1. All domain types used across the assess module and downstream consumers
 *      (AttackGraphService, ReportTools, OrchestrateTools).
 *   2. The IAssessmentProvider contract that every data-source adapter must
 *      implement.
 *
 * AdStrikeDataService re-exports every type defined here, so all existing
 * import statements throughout the codebase continue to work without change.
 *
 * Adding a new provider (LDAP, BloodHound, etc.):
 *   1. Create a class in this directory that implements IAssessmentProvider.
 *   2. Register it in AssessModule providers in place of MockAssessmentProvider.
 *   3. Update AdStrikeDataService's @Injectable({ deps: [...] }) to inject it.
 */

// =============================================================================
// Domain types
// =============================================================================

export interface AdAsset {
  id: string;
  hostname: string;
  domain: string;
  assessmentId: string;
  type: string;
  os: string;
  ip: string;
  roles: string[];
  riskLevel: string;
  riskScore: number;
  findingCount: number;
  imageUrl: string;
}

export interface AttackPathStep {
  order: number;
  action: string;
  mitre: string;
  mitreName: string;
}

export interface AttackPath {
  assetId: string;
  title: string;
  exploitable: boolean;
  confidence: string;
  summary: string;
  steps: AttackPathStep[];
  mitreTags: string[];
  findingIds: string[];
  impact: string;
}

export interface ChainNode {
  step: number;
  assetId: string;
  finding: string;
  action?: string;
  mitre: string[];
}

export interface Chain {
  assessmentId: string;
  title: string;
  startPrivilege: string;
  endPrivilege: string;
  overallRisk: string;
  nodes: ChainNode[];
  summary: string;
  mitreTags: string[];
}

export interface RemediationFix {
  order: number;
  action: string;
  owner: string;
  eta: string;
}

export interface SimulatedImpact {
  riskScoreBefore: number;
  riskScoreAfter: number;
  chainBroken: boolean;
  brokenAtStep: number;
  residualRisk: string;
  narrative: string;
}

export interface Remediation {
  findingId: string;
  title: string;
  priority: string;
  effort: string;
  fixes: RemediationFix[];
  simulatedImpact: SimulatedImpact;
}

export interface Finding {
  id: string;
  assetId: string;
  assessmentId: string;
  title: string;
  severity: string;
  cvss: number;
  mitreTags: string[];
  description: string;
}

export interface Assessment {
  id: string;
  name: string;
  scope: string;
  startedAt: string;
  status: string;
  authorizedBy: string;
}

// =============================================================================
// Provider interface
// =============================================================================

/**
 * IAssessmentProvider
 *
 * The data-access contract every provider must satisfy. AdStrikeDataService
 * holds a reference to the active provider and delegates all calls to it.
 *
 * Implementations must be decorated with @Injectable() and registered in
 * AssessModule before AdStrikeDataService in the providers array (DI order).
 */
export interface IAssessmentProvider {
  /**
   * Human-readable identifier surfaced in logs and health checks.
   * Examples: 'mock-fixture', 'ldap', 'bloodhound'.
   */
  readonly providerName: string;

  /** Return all assets known to this provider. */
  getAssets(): AdAsset[];

  /**
   * Filter assets by any combination of scope (domain FQDN or hostname
   * fragment), asset type (kebab-case), and assessment id prefix match.
   */
  findAssetsByScope(scope?: string, type?: string, assessmentId?: string): AdAsset[];

  /** Look up a single asset by its id. Returns undefined when not found. */
  getAsset(assetId: string): AdAsset | undefined;

  /**
   * Return the validated attack path for the given asset id.
   * Returns undefined when no path has been registered for that asset.
   */
  getAttackPath(assetId: string): AttackPath | undefined;

  /** Return the ids of all assets that have a registered attack path. */
  getAttackPathAssetIds(): string[];

  /**
   * Return the privilege-escalation chain for a given assessment id.
   * Returns undefined when no chain exists for that assessment.
   */
  getChain(assessmentId: string): Chain | undefined;

  /**
   * Return the remediation plan for the given finding id.
   * Returns undefined when no remediation has been registered.
   */
  getRemediation(findingId: string): Remediation | undefined;

  /**
   * Look up assessment metadata by id.
   * Returns undefined when the assessment is not registered with this provider.
   */
  getAssessment(assessmentId: string): Assessment | undefined;

  /**
   * Return all findings, optionally filtered to a specific assessment.
   * Results are unordered; callers sort as required.
   */
  getFindings(assessmentId?: string): Finding[];

  /** Look up a single finding by its id. Returns undefined when not found. */
  getFinding(findingId: string): Finding | undefined;

  /**
   * Return finding ids that belong to the given assessment AND have an
   * associated remediation plan registered with this provider.
   */
  getRemediationIdsForAssessment(assessmentId: string): string[];
}
