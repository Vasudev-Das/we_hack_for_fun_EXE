/**
 * GraphBuilderService — ADStrike
 *
 * Assembles a complete, enriched AttackGraph by combining:
 *   1. The asset-centric base graph from AttackGraphService.buildGraph()
 *   2. Synthesized nodes for Users, Groups, Trusts (derived from findings /
 *      attack-path text / standard AD topology) via GraphNodeFactory
 *   3. Typed edges for Membership, Admin rights, Delegation, ACL abuse,
 *      Sessions, and Attack paths via GraphNodeFactory
 *
 * Visualization independence: the returned AttackGraph and GraphBuildResult
 * are plain serializable data structures with no rendering hints, no
 * framework bindings, and no format assumptions.
 *
 * Integration contract:
 *   - After buildEnrichedGraph() the enriched graph is pushed into
 *     AttackGraphService via setGraph(), so the existing
 *     security://attack-graph resource and all algorithms (Dijkstra, DFS,
 *     criticality scoring) immediately operate on the richer graph.
 *   - Callers that want only the base asset graph can still call
 *     AttackGraphService.buildGraph() directly — this service does not
 *     replace it.
 *
 * Thread-safety: this service holds no mutable state. buildEnrichedGraph()
 * is a pure transformation; the only side-effect is the setGraph() call.
 */
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import { AttackGraphService } from './attack-graph.service.js';
import { GraphNodeFactory } from './graph-node.factory.js';
import type { GraphBuildRequest, GraphBuildResult } from './graph-builder.types.js';
export declare class GraphBuilderService {
    private readonly dataService;
    private readonly attackGraphService;
    private readonly factory;
    constructor(dataService: AdStrikeDataService, attackGraphService: AttackGraphService, factory: GraphNodeFactory);
    /**
     * Build and return an enriched AttackGraph.
     *
     * Phase 1 — Base: runs AttackGraphService.buildGraph() to get asset nodes
     *   and path edges already computed by the existing engine.
     * Phase 2 — Groups: synthesizes standard privileged AD group nodes for
     *   each domain observed in the assessment.
     * Phase 3 — Users: synthesizes user / service-account nodes from findings,
     *   attack-path text, and service-account typed assets.
     * Phase 4 — Trusts: synthesizes trust nodes and Trusts/TrustedBy edges
     *   from multi-domain assets and trust-related findings.
     * Phase 5 — Privilege edges: builds AdminTo, Delegation, and ACL-abuse
     *   edges from finding MITRE tags.
     * Phase 6 — Membership edges: connects synthesized principals to groups.
     * Phase 7 — Session edges: derives HasSession edges from attack paths
     *   that use session-based pivot techniques.
     * Phase 8 — Merge and publish: merges all nodes/edges, de-duplicates by id,
     *   and calls AttackGraphService.setGraph() for immediate availability.
     *
     * @param request - Scoped build request.
     * @returns GraphBuildResult with the enriched graph and section counts.
     */
    buildEnrichedGraph(request: GraphBuildRequest): Promise<GraphBuildResult>;
    private synthesizeUserNodes;
    /**
     * Scan finding descriptions for mentions of service-account-style strings
     * (patterns like SVC-*, *$, krb*, svc*) and build ServiceAccountNodes.
     */
    private extractAccountsFromFindings;
    private synthesizeTrustElements;
    private deriveForestRootDomain;
    /**
     * Build AdminTo edges from findings whose MITRE tags or description indicate
     * local privilege escalation or domain admin escalation.
     * Targets are Domain Controller and high-risk asset nodes in the base graph.
     */
    private buildAdminEdges;
    /**
     * Build Delegation edges from findings with delegation-related MITRE tags
     * (T1134, T1558, T1550.003). Targets are Domain Controllers and high-risk
     * service-account nodes.
     */
    private buildDelegationEdges;
    /**
     * Build ACL-abuse edges from findings with ACL-related MITRE tags
     * (T1222, T1484). Represents WriteDACL, GenericAll, or WriteOwner rights
     * that principals have over target objects.
     */
    private buildAclAbuseEdges;
    /**
     * Build MemberOf edges connecting:
     *   - All DC asset nodes → "Domain Controllers" group
     *   - All service-account nodes → "Administrators" group (if they are
     *     admin-count flagged or critical)
     */
    private buildMembershipEdges;
    /**
     * Derive HasSession edges from attack paths that use session-based pivot
     * techniques (T1550, T1563). The session edge connects a computer node to
     * a user/service-account node — modelling a privileged account with an
     * active session on a potentially compromised host.
     */
    private buildSessionEdges;
    /** Collect unique domain FQDNs from assets, normalized to uppercase. */
    private collectDomains;
    /** Find a group node id by its samAccountName prefix. */
    private findGroupNodeId;
    /** Infer the ACL edge kind from a finding's description and MITRE tags. */
    private inferAclKind;
}
//# sourceMappingURL=graph-builder.service.d.ts.map