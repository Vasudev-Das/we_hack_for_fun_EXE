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
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { Injectable } from '@nitrostack/core';
import { MockAssessmentProvider } from './providers/mock.provider.js';
// =============================================================================
// Service
// =============================================================================
let AdStrikeDataService = class AdStrikeDataService {
    provider;
    constructor(provider) {
        this.provider = provider;
    }
    getAssets() {
        return this.provider.getAssets();
    }
    findAssetsByScope(scope, type, assessmentId) {
        return this.provider.findAssetsByScope(scope, type, assessmentId);
    }
    getAsset(assetId) {
        return this.provider.getAsset(assetId);
    }
    getAttackPath(assetId) {
        return this.provider.getAttackPath(assetId);
    }
    getAttackPathAssetIds() {
        return this.provider.getAttackPathAssetIds();
    }
    getChain(assessmentId) {
        return this.provider.getChain(assessmentId);
    }
    getRemediation(findingId) {
        return this.provider.getRemediation(findingId);
    }
    getAssessment(assessmentId) {
        return this.provider.getAssessment(assessmentId);
    }
    getFindings(assessmentId) {
        return this.provider.getFindings(assessmentId);
    }
    getFinding(findingId) {
        return this.provider.getFinding(findingId);
    }
    getRemediationIdsForAssessment(assessmentId) {
        return this.provider.getRemediationIdsForAssessment(assessmentId);
    }
    setLdapData(newData) {
        this.provider.setLdapData(newData);
    }
};
AdStrikeDataService = __decorate([
    Injectable({ deps: [MockAssessmentProvider] }),
    __metadata("design:paramtypes", [MockAssessmentProvider])
], AdStrikeDataService);
export { AdStrikeDataService };
//# sourceMappingURL=adstrike-data.service.js.map