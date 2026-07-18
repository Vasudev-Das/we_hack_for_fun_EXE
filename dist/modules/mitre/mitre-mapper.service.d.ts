/**
 * MitreMapperService — ADStrike
 *
 * Maps raw ATT&CK technique ids (from findings, attack paths, graph edges,
 * or AssessmentEngineService output) to fully enriched technique records
 * sourced from the data-driven technique catalogue.
 *
 * Key design decisions:
 *   - Stateless after index build: the index is built lazily from the
 *     catalogue array on first mapTechniques() call and never mutated.
 *   - Sub-technique → parent fallback: if T1003.006 is not in the catalogue
 *     (impossible today but future-safe), the parent T1003 is tried.
 *   - Consumes AttackPlanner output: fromAssessmentResult() accepts an
 *     AssessmentRunResult directly so OrchestrateTools / future tools can
 *     call a single method.
 *   - Separation of concerns: all ATT&CK knowledge lives in
 *     data/technique-catalogue.ts. This file contains zero hard-coded
 *     technique data.
 */
import type { MitreTechniqueEntry, MitreTactic, MitreMapInput, MitreMapResult } from './mitre-mapper.types.js';
import type { AssessmentRunResult } from '../assess/assessment-engine.types.js';
import { AdStrikeDataService } from '../assess/adstrike-data.service.js';
export declare class MitreMapperService {
    private readonly dataService;
    /**
     * Lazily built index: technique id → catalogue entry.
     * Includes both technique ids and sub-technique ids.
     * Built once on first mapTechniques() call.
     */
    private techniqueIndex;
    constructor(dataService: AdStrikeDataService);
    /**
     * Map a list of raw ATT&CK technique ids to fully enriched technique records.
     *
     * Resolution order for each id:
     *   1. Exact match in catalogue (e.g. "T1003.006")
     *   2. Parent id match (strip sub-technique suffix: "T1003.006" → "T1003")
     *   3. Unresolved — partial record returned with resolved: false
     *
     * @param input - MitreMapInput with raw ids and optional traceability maps.
     * @returns MitreMapResult with enriched techniques sorted by AD relevance
     *          and prevalence.
     */
    mapTechniques(input: MitreMapInput): MitreMapResult;
    /**
     * Convenience method: consume AssessmentRunResult (the output of
     * AssessmentEngineService.runAssessment(), which is the "AttackPlanner"
     * output in this architecture).
     *
     * Extracts:
     *   - summary.mitreTechniques    (de-duplicated across all findings + paths)
     *   - validatedPaths[].mitreTags (per-path technique ids)
     *
     * Builds the findingIdsByTechnique and assetIdsByTechnique traceability
     * maps so callers get full context without extra data fetching.
     *
     * @param result - Output of AssessmentEngineService.runAssessment().
     * @returns MitreMapResult fully enriched from the assessment result.
     */
    fromAssessmentResult(result: AssessmentRunResult): MitreMapResult;
    /**
     * Look up a single technique id and return its entry.
     * Returns undefined when not found in the catalogue.
     * Useful for enriching individual graph edge metadata.
     */
    lookupTechnique(techniqueId: string): MitreTechniqueEntry | undefined;
    /**
     * Return all technique entries for a given ATT&CK tactic.
     * Useful for tactic-coverage reports and navigator layer export.
     */
    getByTactic(tactic: MitreTactic): MitreTechniqueEntry[];
    /**
     * Return all technique entries with adRelevant === true.
     * Used by report tools to focus on AD-specific technique coverage.
     */
    getAdRelevantTechniques(): MitreTechniqueEntry[];
    /**
     * Return the total number of entries in the catalogue.
     * Useful for health checks and catalogue-coverage assertions.
     */
    getCatalogueSize(): number;
    /**
     * Build (or return cached) the technique index.
     * Idempotent: after the first build the same Map reference is always returned.
     */
    private getIndex;
    /**
     * Resolve a technique id to a catalogue entry with sub-technique → parent
     * fallback. Side-effect: pushes to resolvedViaParent when parent fallback
     * is used.
     */
    private resolveEntry;
    /**
     * Produce a partial MappedTechnique for an unresolved technique id.
     * The consumer receives a record with resolved: false and a description
     * note, rather than the caller having to handle nulls.
     */
    private unresolvedRecord;
}
//# sourceMappingURL=mitre-mapper.service.d.ts.map