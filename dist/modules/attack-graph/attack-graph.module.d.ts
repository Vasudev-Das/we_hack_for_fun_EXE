/**
 * Attack Graph Engine module.
 *
 * Provider registration order matters for DI resolution:
 *   1. GraphNodeFactory       — no deps; must be first
 *   2. AttackGraphService     — depends on AdStrikeDataService (from AssessModule)
 *   3. GraphBuilderService    — depends on AdStrikeDataService + AttackGraphService
 *                               + GraphNodeFactory
 *   4. AttackGraphResources   — depends on AttackGraphService
 *
 * Exports:
 *   - AttackGraphService    — for OrchestrateModule path queries
 *   - GraphBuilderService   — for OrchestrateModule enriched-graph builds
 *
 * GraphNodeFactory is intentionally NOT exported: it is an internal factory
 * whose methods are only called by GraphBuilderService.
 */
export declare class AttackGraphModule {
}
//# sourceMappingURL=attack-graph.module.d.ts.map