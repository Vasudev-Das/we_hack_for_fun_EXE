/**
 * MitreModule — ADStrike
 *
 * Exposes MitreMapperService for import by any module that needs to enrich
 * raw ATT&CK technique ids with full descriptions, detections, and mitigations.
 *
 * Current consumers:
 *   - AppModule (global registration — available to all modules via import)
 *
 * Planned consumers (roadmap):
 *   - OrchestrateModule: replace shallow techniqueMap in step 5 of
 *     run-red-team-assessment with MitreMapperService.fromAssessmentResult()
 *   - ReportModule: include enriched technique table in technical reports
 *
 * This module has no controllers (no MCP tools or resources registered here).
 * MitreMapperService is a pure injectable service consumed via DI.
 */
export declare class MitreModule {
}
//# sourceMappingURL=mitre.module.d.ts.map