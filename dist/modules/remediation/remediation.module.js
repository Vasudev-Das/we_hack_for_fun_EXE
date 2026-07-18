/**
 * RemediationModule — ADStrike
 *
 * Exposes RemediationEngineService for import by any module that needs to
 * produce scored, narrated remediation recommendations from Risk Engine and
 * MITRE mapper output.
 *
 * Imports:
 *   - AssessModule  — provides AdStrikeDataService (findings, remediations,
 *                     attack paths, chain, assets)
 *   - MitreModule   — provides MitreMapperService (enriched technique context
 *                     for security impact narratives and validation steps)
 *
 * Does NOT import ReportModule. ReportTools.remediationPlan is a registered
 * MCP tool handler; RemediationEngineService is a pure computation service.
 * Both coexist independently — neither modifies the other.
 *
 * Current consumers:
 *   - AppModule (global registration — available to all modules via import)
 *
 * Planned consumers (roadmap):
 *   - OrchestrateModule: replace the flat remediationPlans array in
 *     run-red-team-assessment step 9 with enriched RemediationResult
 */
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Module } from '@nitrostack/core';
import { AssessModule } from '../assess/assess.module.js';
import { MitreModule } from '../mitre/mitre.module.js';
import { RemediationEngineService } from './remediation-engine.service.js';
let RemediationModule = class RemediationModule {
};
RemediationModule = __decorate([
    Module({
        name: 'remediation',
        description: 'Remediation engine — generates prioritized, narrated recommendations consuming Risk Engine and MITRE mapper output',
        imports: [AssessModule, MitreModule],
        providers: [RemediationEngineService],
        exports: [RemediationEngineService]
    })
], RemediationModule);
export { RemediationModule };
//# sourceMappingURL=remediation.module.js.map