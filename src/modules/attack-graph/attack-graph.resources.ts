import {
  Injectable,
  ResourceDecorator as Resource,
  ExecutionContext
} from '@nitrostack/core';
import { AttackGraphService } from './attack-graph.service.js';
import type { AttackGraph } from './attack-graph.types.js';

/** Default lab assessment used when the in-memory graph has not been built yet. */
const DEFAULT_ASSESSMENT_ID = 'ASMT-2026-0714';
const DEFAULT_SCOPE = 'CORP.LOCAL';

/**
 * MCP Resources for the Attack Graph Engine (Step 5).
 *
 * Exposes `security://attack-graph` as structured JSON for clients and models.
 * Does not modify any existing resources or tools.
 */
@Injectable({ deps: [AttackGraphService] })
export class AttackGraphResources {
  constructor(private readonly attackGraphService: AttackGraphService) {}

  @Resource({
    uri: 'security://attack-graph',
    name: 'attack-graph',
    title: 'AD Attack Graph',
    description:
      'Structured privilege-escalation attack graph for authorized AD assessments (nodes, edges, critical assets/relationships, known paths). Built from discover-assets, validate-path, and chain-findings data for the lab assessment (e.g. ASMT-2026-0714 / CORP.LOCAL).',
    mimeType: 'application/json',
    metadata: {
      cacheable: true,
      cacheMaxAge: 30_000
    },
    examples: {
      response: {
        uri: 'security://attack-graph',
        version: '1.0.0',
        assessmentId: 'ASMT-2026-0714',
        domain: 'CORP.LOCAL',
        nodeCount: 0,
        edgeCount: 0,
        nodes: [],
        edges: [],
        criticalAssetIds: [],
        criticalRelationshipIds: [],
        paths: []
      }
    }
  })
  async getAttackGraph(uri: string, ctx: ExecutionContext) {
    ctx.logger.info('Reading attack graph resource', { uri });

    let graph = this.attackGraphService.getGraph();
    if (!graph.nodes?.length) {
      graph = await this.attackGraphService.buildGraph({
        assessmentId: DEFAULT_ASSESSMENT_ID,
        scope: DEFAULT_SCOPE,
        markCriticalAssets: true,
        markCriticalRelationships: true
      });
    }

    return this.toResourcePayload(uri, graph);
  }

  /**
   * Structured JSON payload for resources/read.
   * Framework wraps plain objects as `{ type: 'json', data }`.
   */
  private toResourcePayload(uri: string, graph: AttackGraph) {
    const nodes = graph.nodes ?? [];
    const edges = graph.edges ?? [];
    const criticalAssetIds = graph.criticalAssetIds ?? [];
    const criticalRelationshipIds = graph.criticalRelationshipIds ?? [];
    const paths = graph.paths ?? [];

    return {
      uri,
      version: graph.version ?? '1.0.0',
      assessmentId: graph.assessmentId ?? DEFAULT_ASSESSMENT_ID,
      domain: graph.domain ?? DEFAULT_SCOPE,
      generatedAt: graph.generatedAt ?? new Date().toISOString(),
      nodeCount: nodes.length,
      edgeCount: edges.length,
      criticalAssetCount: criticalAssetIds.length,
      criticalRelationshipCount: criticalRelationshipIds.length,
      pathCount: paths.length,
      nodes,
      edges,
      criticalAssetIds,
      criticalRelationshipIds,
      paths,
      validatedPaths: graph.validatedPaths ?? [],
      validatedPathCount: graph.validatedPathCount ?? 0,
      exploitablePathCount: graph.exploitablePathCount ?? 0
    };
  }
}
