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

import { Injectable } from '@nitrostack/core';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import type {
  IAssessmentProvider,
  AdAsset,
  AttackPath,
  Chain,
  Remediation,
  Assessment,
  Finding
} from './assessment-provider.interface.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// =============================================================================
// Internal fixture shape
// =============================================================================

/** Raw structure of fixtures/assets.json. Internal to this provider. */
interface AdStrikeFixtureData {
  assessments: Assessment[];
  assets: AdAsset[];
  attackPaths: Record<string, AttackPath>;
  findings: Finding[];
  chains: Record<string, Chain>;
  remediations: Record<string, Remediation>;
}

// =============================================================================
// Provider implementation
// =============================================================================

@Injectable()
export class MockAssessmentProvider implements IAssessmentProvider {
  readonly providerName = 'mock-fixture';

  private data: AdStrikeFixtureData;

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
    this.data = JSON.parse(raw) as AdStrikeFixtureData;
  }

  setLdapData(newData: AdStrikeFixtureData): void {
    this.data = newData;
  }

  // ---------------------------------------------------------------------------
  // IAssessmentProvider implementation
  // ---------------------------------------------------------------------------

  getAssets(): AdAsset[] {
    return this.data.assets ?? [];
  }

  findAssetsByScope(scope?: string, type?: string, assessmentId?: string): AdAsset[] {
    let list = this.getAssets();

    if (scope) {
      const s = scope.toLowerCase();
      list = list.filter(
        (a) => a.domain.toLowerCase() === s || a.hostname.toLowerCase().includes(s)
      );
    }

    if (type) {
      const t = type.toLowerCase().replace(/\s+/g, '-');
      list = list.filter((a) => a.type === t);
    }

    if (assessmentId) {
      const aid = assessmentId.toLowerCase();
      list = list.filter(
        (a) =>
          a.assessmentId.toLowerCase() === aid ||
          a.assessmentId.toLowerCase().startsWith(aid) ||
          aid.startsWith(a.assessmentId.toLowerCase())
      );
    }

    return list;
  }

  getAsset(assetId: string): AdAsset | undefined {
    return this.getAssets().find((a) => a.id === assetId);
  }

  getAttackPath(assetId: string): AttackPath | undefined {
    return this.data.attackPaths?.[assetId];
  }

  getAttackPathAssetIds(): string[] {
    return Object.keys(this.data.attackPaths ?? {});
  }

  getChain(assessmentId: string): Chain | undefined {
    return this.data.chains?.[assessmentId];
  }

  getRemediation(findingId: string): Remediation | undefined {
    return this.data.remediations?.[findingId];
  }

  getAssessment(assessmentId: string): Assessment | undefined {
    return (this.data.assessments ?? []).find((a) => a.id === assessmentId);
  }

  getFindings(assessmentId?: string): Finding[] {
    const list = this.data.findings ?? [];
    if (!assessmentId) return list;
    return list.filter((f) => f.assessmentId === assessmentId);
  }

  getFinding(findingId: string): Finding | undefined {
    return (this.data.findings ?? []).find((f) => f.id === findingId);
  }

  getRemediationIdsForAssessment(assessmentId: string): string[] {
    const findingIds = this.getFindings(assessmentId).map((f) => f.id);
    return findingIds.filter((id) => Boolean(this.data.remediations?.[id]));
  }
}
