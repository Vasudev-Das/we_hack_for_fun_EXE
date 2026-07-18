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

import { Module } from '@nitrostack/core';
import { AssessModule } from '../assess/assess.module.js';
import { MitreModule } from '../mitre/mitre.module.js';
import { RemediationEngineService } from './remediation-engine.service.js';

@Module({
  name: 'remediation',
  description:
    'Remediation engine — generates prioritized, narrated recommendations consuming Risk Engine and MITRE mapper output',
  imports: [AssessModule, MitreModule],
  providers: [RemediationEngineService],
  exports: [RemediationEngineService]
})
export class RemediationModule {}
