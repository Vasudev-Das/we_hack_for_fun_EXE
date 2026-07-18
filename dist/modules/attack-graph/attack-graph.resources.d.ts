import { ExecutionContext } from '@nitrostack/core';
import { AttackGraphService } from './attack-graph.service.js';
/**
 * MCP Resources for the Attack Graph Engine (Step 5).
 *
 * Exposes `security://attack-graph` as structured JSON for clients and models.
 * Does not modify any existing resources or tools.
 */
export declare class AttackGraphResources {
    private readonly attackGraphService;
    constructor(attackGraphService: AttackGraphService);
    getAttackGraph(uri: string, ctx: ExecutionContext): Promise<{
        uri: string;
        version: string;
        assessmentId: string;
        domain: string;
        generatedAt: string;
        nodeCount: number;
        edgeCount: number;
        criticalAssetCount: number;
        criticalRelationshipCount: number;
        pathCount: number;
        nodes: import("./attack-graph.types.js").AttackGraphNode[];
        edges: import("./attack-graph.types.js").AttackGraphEdge[];
        criticalAssetIds: string[];
        criticalRelationshipIds: string[];
        paths: import("./attack-graph.types.js").AttackGraphPath[];
        validatedPaths: any[];
        validatedPathCount: number;
        exploitablePathCount: number;
    }>;
    /**
     * Structured JSON payload for resources/read.
     * Framework wraps plain objects as `{ type: 'json', data }`.
     */
    private toResourcePayload;
}
//# sourceMappingURL=attack-graph.resources.d.ts.map