/**
 * MockAssessmentProvider — ADStrike
 *
 * File-backed IAssessmentProvider implementation. Reads fixtures/assets.json
 * once at construction time and serves all data-access calls from memory.
 *
 * This is the current (and default) production provider. It is used for local
 * development, automated tests, and lab demonstrations that do not require a
 * live Active Directory connection.
 *
 * Path resolution: three candidates are tried in order so the server works
 * whether started from the project root (process.cwd()) or run from the
 * compiled dist/ output directory.
 *
 * Swapping providers:
 *   - Create a class in this directory that implements IAssessmentProvider.
 *   - Register it in AssessModule providers list in place of this class.
 *   - Update AdStrikeDataService's @Injectable({ deps: [...] }) to match.
 *   - This file should not need to change.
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
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// =============================================================================
// Provider implementation
// =============================================================================
let MockAssessmentProvider = class MockAssessmentProvider {
    providerName = 'mock-fixture';
    data;
    constructor() {
        // Resolve the fixture file from three candidate paths to support both
        // running from the project root and from a compiled dist/ directory.
        const candidates = [
            path.resolve(process.cwd(), 'fixtures/assets.json'),
            // From dist/modules/assess/providers/ → up 4 levels to project root
            path.resolve(__dirname, '../../../../fixtures/assets.json'),
            // Fallback: one additional level up (non-standard run locations)
            path.resolve(__dirname, '../../../../../fixtures/assets.json')
        ];
        const found = candidates.find((p) => fs.existsSync(p));
        const raw = found ? fs.readFileSync(found, 'utf-8') : '{}';
        this.data = JSON.parse(raw);
    }
    setLdapData(newData) {
        this.data = newData;
    }
    // ---------------------------------------------------------------------------
    // IAssessmentProvider implementation
    // ---------------------------------------------------------------------------
    getAssets() {
        return this.data.assets ?? [];
    }
    findAssetsByScope(scope, type, assessmentId) {
        let list = this.getAssets();
        if (scope) {
            const s = scope.toLowerCase();
            list = list.filter((a) => a.domain.toLowerCase() === s || a.hostname.toLowerCase().includes(s));
        }
        if (type) {
            const t = type.toLowerCase().replace(/\s+/g, '-');
            list = list.filter((a) => a.type === t);
        }
        if (assessmentId) {
            const aid = assessmentId.toLowerCase();
            list = list.filter((a) => a.assessmentId.toLowerCase() === aid ||
                a.assessmentId.toLowerCase().startsWith(aid) ||
                aid.startsWith(a.assessmentId.toLowerCase()));
        }
        return list;
    }
    getAsset(assetId) {
        return this.getAssets().find((a) => a.id === assetId);
    }
    getAttackPath(assetId) {
        return this.data.attackPaths?.[assetId];
    }
    getAttackPathAssetIds() {
        return Object.keys(this.data.attackPaths ?? {});
    }
    getChain(assessmentId) {
        return this.data.chains?.[assessmentId];
    }
    getRemediation(findingId) {
        return this.data.remediations?.[findingId];
    }
    getAssessment(assessmentId) {
        return (this.data.assessments ?? []).find((a) => a.id === assessmentId);
    }
    getFindings(assessmentId) {
        const list = this.data.findings ?? [];
        if (!assessmentId)
            return list;
        return list.filter((f) => f.assessmentId === assessmentId);
    }
    getFinding(findingId) {
        return (this.data.findings ?? []).find((f) => f.id === findingId);
    }
    getRemediationIdsForAssessment(assessmentId) {
        const findingIds = this.getFindings(assessmentId).map((f) => f.id);
        return findingIds.filter((id) => Boolean(this.data.remediations?.[id]));
    }
};
MockAssessmentProvider = __decorate([
    Injectable(),
    __metadata("design:paramtypes", [])
], MockAssessmentProvider);
export { MockAssessmentProvider };
//# sourceMappingURL=mock.provider.js.map