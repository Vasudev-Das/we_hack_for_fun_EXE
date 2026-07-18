import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
import type { AttackGraph, AttackGraphEdge, AttackGraphNode, AttackGraphPath, BuildAttackGraphOptions, CriticalAssetResult, CriticalRelationshipResult, PathQueryOptions } from './attack-graph.types.js';
import { LdapService } from '../ldap/ldap.service.js';
/**
 * Attack Graph Engine — Step 4.
 *
 * Builds an in-memory privilege-escalation graph from existing findings
 * (discover-assets / validate-path / chain-findings data surfaces) and runs
 * path + criticality algorithms. Does not call or modify tool handlers.
 */
export declare class AttackGraphService {
    private readonly dataService;
    private readonly ldapService;
    private graph;
    constructor(dataService: AdStrikeDataService, ldapService: LdapService);
    /** Returns a deep-enough snapshot of the current graph (no mutation of internals). */
    getGraph(): AttackGraph;
    /** Replace the in-memory graph (used by later build steps / tests). */
    setGraph(graph: AttackGraph): void;
    /** Reset to an empty graph container. */
    clear(): void;
    getNodes(): AttackGraphNode[];
    getEdges(): AttackGraphEdge[];
    getNodeById(id: string): AttackGraphNode | undefined;
    getEdgeById(id: string): AttackGraphEdge | undefined;
    /**
     * Build the attack graph from pipeline data:
     * - discover-assets → AdStrikeDataService.findAssetsByScope
     * - validate-path   → AdStrikeDataService.getAttackPath / getAttackPathAssetIds
     * - chain-findings  → AdStrikeDataService.getChain
     *
     * Then runs identifyCriticalAssets / identifyCriticalRelationships when enabled.
     * Does not invoke MCP tool handlers.
     */
    buildGraph(options?: BuildAttackGraphOptions): Promise<AttackGraph>;
    /**
     * Weighted shortest escalation path from source → target (Dijkstra).
     * Edge weight defaults to 1; lower weight = easier for an attacker.
     * Returns undefined when source/target missing or unreachable.
     */
    findShortestEscalationPath(options: PathQueryOptions): AttackGraphPath | undefined;
    /**
     * Enumerate simple paths from source → target (DFS with cycle guard).
     * Bounded by maxDepth and maxPaths. Paths sorted by totalWeight ascending.
     */
    findAllPaths(options: PathQueryOptions): AttackGraphPath[];
    /**
     * Rank nodes by tier-0 signals, finding severity, degree, and path centrality.
     * Reuses existing findings attached to nodes / AdStrikeDataService.
     */
    identifyCriticalAssets(): CriticalAssetResult[];
    /**
     * Rank edges by exploitability, ACL impact, path frequency, and finding linkage.
     * Reuses edge metadata findingIds and known graph paths.
     */
    identifyCriticalRelationships(): CriticalRelationshipResult[];
    private buildAdjacency;
    private edgeWeight;
    private computeGraphMetrics;
    private countNodesOnKnownPaths;
    private countEdgesOnKnownPaths;
    /**
     * Sample shortest paths among high-value nodes to boost bridge edges.
     * Bounded: at most a handful of sources/targets from the graph.
     */
    private countEdgesOnShortestAmongHighValue;
    private criticalEdgeKindScore;
    private nodeFromAsset;
    private ensureAssetNode;
    private edgesFromAttackPath;
    private edgesFromPathSteps;
    private edgesFromChain;
    private pathFromChain;
    private mapAssetTypeToNodeKind;
    private inferEdgeKindFromPath;
    private inferEdgeKindFromText;
    private confidenceToWeight;
    private riskToWeight;
    private groupFindingsByAsset;
    private findingIdsFromChainNode;
    private assessmentMatches;
    private resolveAssessmentId;
    private collectChainAssessmentIds;
    private static emptyGraph;
}
//# sourceMappingURL=attack-graph.service.d.ts.map