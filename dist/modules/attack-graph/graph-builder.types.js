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
export {};
//# sourceMappingURL=graph-builder.types.js.map