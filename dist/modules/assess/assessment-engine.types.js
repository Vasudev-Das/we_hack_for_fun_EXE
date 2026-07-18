/**
 * Assessment Engine Types — ADStrike
 *
 * Request and result shapes for AssessmentEngineService.runAssessment().
 *
 * These types are distinct from the provider-level domain types defined in
 * assessment-provider.interface.ts. They represent the orchestrated,
 * summarized output of a full assessment run: discovered assets, validated
 * attack paths, and aggregated risk metrics.
 *
 * Tools (e.g. run-red-team-assessment) and widgets should format their
 * output from AssessmentRunResult rather than calling data-service methods
 * directly, so the summarization logic stays in one place.
 */
export {};
//# sourceMappingURL=assessment-engine.types.js.map