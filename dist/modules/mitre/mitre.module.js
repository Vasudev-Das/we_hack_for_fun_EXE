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
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Module } from '@nitrostack/core';
import { MitreMapperService } from './mitre-mapper.service.js';
import { AssessModule } from '../assess/assess.module.js';
let MitreModule = class MitreModule {
};
MitreModule = __decorate([
    Module({
        name: 'mitre',
        description: 'MITRE ATT&CK mapper — enriches raw technique ids with descriptions, detection opportunities, and mitigation references from a data-driven catalogue',
        imports: [AssessModule],
        providers: [MitreMapperService],
        exports: [MitreMapperService]
    })
], MitreModule);
export { MitreModule };
//# sourceMappingURL=mitre.module.js.map