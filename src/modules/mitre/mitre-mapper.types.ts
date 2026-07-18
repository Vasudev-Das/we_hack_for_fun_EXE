/**
 * MITRE ATT&CK Mapper Types — ADStrike
 *
 * Type contracts consumed by MitreMapperService, OrchestrateTools (enriched
 * mapping), and any future report or widget that surfaces ATT&CK context.
 *
 * All types are visualization-independent plain data structures.
 */

// =============================================================================
// Catalogue entry (what lives in technique-catalogue.ts)
// =============================================================================

/** ATT&CK tactic names used across Enterprise and ICS matrices. */
export type MitreTactic =
  | 'Reconnaissance'
  | 'Resource Development'
  | 'Initial Access'
  | 'Execution'
  | 'Persistence'
  | 'Privilege Escalation'
  | 'Defense Evasion'
  | 'Credential Access'
  | 'Discovery'
  | 'Lateral Movement'
  | 'Collection'
  | 'Command and Control'
  | 'Exfiltration'
  | 'Impact';

/** Severity signal for how commonly exploited a technique is in the wild. */
export type MitrePrevalence = 'very-high' | 'high' | 'medium' | 'low';

/**
 * MitreTechniqueEntry
 *
 * A single row in the technique catalogue. Fields map to ATT&CK navigator
 * columns and NIST SP 800-53 / D3FEND mitigation references.
 */
export interface MitreTechniqueEntry {
  /** ATT&CK technique or sub-technique id, e.g. "T1003.006". */
  id: string;
  /** Human-readable technique name, e.g. "OS Credential Dumping: DCSync". */
  name: string;
  /** Parent technique id when this is a sub-technique, e.g. "T1003". */
  parentId?: string;
  /** Primary tactic this technique falls under. */
  tactic: MitreTactic;
  /** Additional tactics when the technique spans multiple kill-chain phases. */
  additionalTactics?: MitreTactic[];
  /**
   * Concise description of the technique's mechanism.
   * Sourced from ATT&CK knowledge base; trimmed for API response size.
   */
  description: string;
  /**
   * Concrete detection opportunities for blue-team implementation.
   * Each entry is a distinct detection signal or log source.
   */
  detections: string[];
  /**
   * Mitigation references — control ids and recommended countermeasures.
   * Format: "<control-ref> — <action>".
   */
  mitigations: string[];
  /** How commonly observed this technique is in real-world intrusions. */
  prevalence: MitrePrevalence;
  /** URL to the canonical ATT&CK knowledge-base page. */
  url: string;
  /**
   * Whether this technique is particularly relevant to Active Directory
   * environments. Used to boost sorting priority in AD assessments.
   */
  adRelevant: boolean;
}

// =============================================================================
// Mapper input
// =============================================================================

/**
 * MitreMapInput
 *
 * Accepted by MitreMapperService.mapTechniques(). Designed to consume the
 * direct output of AttackPlanner, AssessmentEngineService.runAssessment(),
 * or the existing techniqueMap produced in OrchestrateTools step 5.
 */
export interface MitreMapInput {
  /**
   * Raw technique ids to look up, e.g. ["T1003.006", "T1558", "T1649"].
   * Sub-technique ids (dot notation) are resolved first; if not in catalogue
   * the parent is tried as fallback.
   */
  techniqueIds: string[];

  /**
   * Optional finding ids that reference each technique, keyed by technique id.
   * When present, they are included in the enriched output for traceability.
   */
  findingIdsByTechnique?: Record<string, string[]>;

  /**
   * Optional asset ids that surface each technique, keyed by technique id.
   * When present, they are included in the enriched output.
   */
  assetIdsByTechnique?: Record<string, string[]>;
}

// =============================================================================
// Per-technique enriched output
// =============================================================================

/**
 * MappedTechnique
 *
 * The fully enriched record returned for one technique id.
 * Fields directly satisfy the user-facing requirements:
 *   - techniqueId, techniqueName, tactic, description,
 *     detectionOpportunities, mitigationReferences.
 */
export interface MappedTechnique {
  /** ATT&CK technique or sub-technique id. */
  techniqueId: string;
  /** Human-readable technique name. */
  techniqueName: string;
  /** Primary ATT&CK tactic. */
  tactic: MitreTactic;
  /** Additional tactics when the technique spans multiple phases. */
  additionalTactics: MitreTactic[];
  /** Concise technique description from the ATT&CK knowledge base. */
  description: string;
  /** Actionable detection opportunities for the blue team. */
  detectionOpportunities: string[];
  /** Mitigation references (control ids + countermeasures). */
  mitigationReferences: string[];
  /** How commonly exploited this technique is in the wild. */
  prevalence: MitrePrevalence;
  /** Canonical ATT&CK knowledge-base URL. */
  url: string;
  /**
   * Whether the technique was found in the catalogue.
   * false means the id was seen in input but has no catalogue entry —
   * a partial record is returned with the id and a note.
   */
  resolved: boolean;
  /** Finding ids that triggered this technique, if provided in input. */
  findingIds: string[];
  /** Asset ids where this technique was observed, if provided in input. */
  assetIds: string[];

  // User-facing specific response properties
  id?: string;
  name?: string;
  relatedFinding?: string;
}

// =============================================================================
// Mapper result
// =============================================================================

/**
 * MitreMapResult
 *
 * Complete output of MitreMapperService.mapTechniques().
 */
export interface MitreMapResult {
  /** Total number of unique technique ids processed. */
  techniqueCount: number;
  /** Techniques found in the catalogue and fully enriched. */
  resolvedCount: number;
  /** Technique ids present in input but absent from the catalogue. */
  unresolvedIds: string[];
  /**
   * Enriched technique records, sorted:
   *   1. AD-relevant techniques first.
   *   2. Within group: prevalence descending (very-high → low).
   *   3. Then alphabetically by techniqueId.
   */
  techniques: MappedTechnique[];
  /**
   * Aggregated tactic coverage: which ATT&CK kill-chain phases are
   * represented in this technique set.
   */
  tacticCoverage: MitreTactic[];
  /**
   * Sub-technique ids that were resolved via their parent (dot-notation
   * id had no direct catalogue entry; parent was used as fallback).
   */
  resolvedViaParent: string[];
}
