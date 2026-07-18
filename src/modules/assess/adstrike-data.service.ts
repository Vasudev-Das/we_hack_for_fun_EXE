/**
 * AdStrikeDataService — ADStrike
 *
 * Public-facing data service for the assess module. All downstream consumers
 * (AttackGraphService, ReportTools, OrchestrateTools, AssessTools,
 * AssessmentEngineService) depend on this class — its public method signatures
 * are frozen and must never be changed without a coordinated migration.
 *
 * This class is now a thin facade. All data-access logic has moved into the
 * registered IAssessmentProvider implementation (currently MockAssessmentProvider).
 * To swap in a different provider (LDAP, BloodHound), change AssessModule's
 * providers array and update the deps array on this decorator accordingly.
 *
 * Domain types are re-exported verbatim from assessment-provider.interface.ts
 * so that every existing import statement throughout the codebase continues to
 * resolve without modification:
 *
 *   import { AdStrikeDataService, type AdAsset, type Chain } from
 *     '../assess/adstrike-data.service.js';   <- still valid
 */

import { Injectable } from '@nitrostack/core';
import { MockAssessmentProvider } from './providers/mock.provider.js';

// =============================================================================
// Re-export domain types — preserves all existing cross-module imports.
// Consumers in attack-graph, report, orchestrate, etc. are unaffected.
// =============================================================================
export type {
  AdAsset,
  AttackPath,
  AttackPathStep,
  Chain,
  ChainNode,
  Remediation,
  RemediationFix,
  SimulatedImpact,
  Finding,
  Assessment,
  IAssessmentProvider
} from './providers/assessment-provider.interface.js';

// =============================================================================
// Service
// =============================================================================

@Injectable({ deps: [MockAssessmentProvider] })
export class AdStrikeDataService {
  constructor(private readonly provider: MockAssessmentProvider) {}

  getAssets() {
    return this.provider.getAssets();
  }

  findAssetsByScope(scope?: string, type?: string, assessmentId?: string) {
    return this.provider.findAssetsByScope(scope, type, assessmentId);
  }

  getAsset(assetId: string) {
    return this.provider.getAsset(assetId);
  }

  getAttackPath(assetId: string) {
    return this.provider.getAttackPath(assetId);
  }

  getAttackPathAssetIds() {
    return this.provider.getAttackPathAssetIds();
  }

  getChain(assessmentId: string) {
    return this.provider.getChain(assessmentId);
  }

  getRemediation(findingId: string) {
    return this.provider.getRemediation(findingId);
  }

  getAssessment(assessmentId: string) {
    return this.provider.getAssessment(assessmentId);
  }

  getFindings(assessmentId?: string) {
    return this.provider.getFindings(assessmentId);
  }

  getFinding(findingId: string) {
    return this.provider.getFinding(findingId);
  }

  getRemediationIdsForAssessment(assessmentId: string) {
    return this.provider.getRemediationIdsForAssessment(assessmentId);
  }

  setLdapData(newData: any) {
    this.provider.setLdapData(newData);
  }
}
