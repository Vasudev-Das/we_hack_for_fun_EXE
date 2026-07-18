/**
 * Graph Builder Types — ADStrike
 *
 * Request and result contracts for GraphBuilderService.buildEnrichedGraph().
 *
 * These types are intentionally separate from the algorithm/schema types in
 * attack-graph.types.ts. They represent the builder layer: what a caller
 * passes in, and the enriched summary it gets back alongside the AttackGraph
 * object that can be handed to visualization consumers.
 *
 * Visualization independence: the AttackGraph returned by GraphBuilderService
 * is a plain data structure with no rendering logic, no framework bindings,
 * and no serialization format assumptions. Callers decide how to render it.
 */

// =============================================================================
// Builder request
// =============================================================================

/**
 * GraphBuildRequest
 *
 * Input to GraphBuilderService.buildEnrichedGraph(). Controls which data
 * surfaces are included in the generated graph.
 */
export interface GraphBuildRequest {
  /**
   * Authorized assessment id used to scope discovery.
   * Example: "ASMT-2026-0714"
   */
  assessmentId?: string;

  /**
   * AD domain scope to filter assets.
   * Example: "CORP.LOCAL"
   */
  scope?: string;

  /**
   * Include user account nodes. Default: true.
   * Currently synthesizes representative user nodes from service-account roles;
   * replaced by live LDAP data when LdapAssessmentProvider is active.
   */
  includeUsers?: boolean;

  /**
   * Include security group nodes and MemberOf edges. Default: true.
   */
  includeGroups?: boolean;

  /**
   * Include computer / host nodes (DCs, member servers, workstations). Default: true.
   */
  includeComputers?: boolean;

  /**
   * Include domain controller nodes with FSMO/GC metadata. Default: true.
   */
  includeDomainControllers?: boolean;

  /**
   * Include trust relationship nodes and Trusts/TrustedBy edges. Default: true.
   */
  includeTrusts?: boolean;

  /**
   * Include HasSession edges derived from attack paths. Default: true.
   */
  includeSessions?: boolean;

  /**
   * Include privilege relationship edges (AdminTo, DCSync, Delegation,
   * ACL-abuse, GenericAll, WriteDACL, etc.) derived from findings and
   * attack paths. Default: true.
   */
  includePrivilegeRelationships?: boolean;

  /**
   * Run criticalAsset and criticalRelationship identification after building.
   * Default: true.
   */
  markCritical?: boolean;
}

// =============================================================================
// Per-section counts
// =============================================================================

/**
 * GraphSectionCounts
 *
 * How many nodes/edges were generated for each requested section.
 * Useful for logging, health checks, and widget stat panels.
 */
export interface GraphSectionCounts {
  userNodes: number;
  groupNodes: number;
  computerNodes: number;
  domainControllerNodes: number;
  trustNodes: number;
  membershipEdges: number;
  adminEdges: number;
  delegationEdges: number;
  aclAbuseEdges: number;
  attackPathEdges: number;
  sessionEdges: number;
}

// =============================================================================
// Builder result
// =============================================================================

/**
 * GraphBuildResult
 *
 * Complete output of one GraphBuilderService.buildEnrichedGraph() call.
 *
 * graph    — The canonical AttackGraph object ready for algorithms or
 *            serialization. Hand it to AttackGraphService.setGraph() to
 *            replace the in-memory singleton, or use it directly.
 * counts   — Section-level node/edge counts for observability.
 * buildId  — Unique id for this build (timestamp + assessment). Used for
 *            cache-busting in resources.
 */
export interface GraphBuildResult {
  /** The fully constructed graph — visualization-independent. */
  graph: import('./attack-graph.types.js').AttackGraph;
  /** Per-section node/edge counts. */
  counts: GraphSectionCounts;
  /** ISO 8601 timestamp when buildEnrichedGraph() was called. */
  builtAt: string;
  /** Resolved assessment id used for this build. */
  assessmentId: string;
  /** Resolved domain scope. */
  scope: string;
  /** Unique build fingerprint (assessmentId + builtAt). */
  buildId: string;
}
