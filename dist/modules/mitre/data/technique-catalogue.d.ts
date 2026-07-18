/**
 * MITRE ATT&CK Technique Catalogue — ADStrike
 *
 * Data-driven lookup table keyed by ATT&CK technique / sub-technique id.
 *
 * Coverage scope:
 *   - Every technique id present in fixtures/assets.json (T1187, T1649,
 *     T1558, T1558.003, T1003.006, T1110.002, T1078.002, T1566, T1649)
 *   - Every technique id referenced in graph-builder.service.ts MITRE sets
 *     (T1134, T1134.001, T1134.003, T1550, T1550.002, T1550.003,
 *      T1563, T1563.001, T1563.002, T1003, T1484, T1484.001, T1484.002,
 *      T1222, T1222.001, T1222.002)
 *   - Full breadth of Active Directory ATT&CK techniques routinely surfaced
 *     in enterprise red-team engagements (BloodHound, Rubeus, Impacket TTPs)
 *
 * Adding a new technique:
 *   1. Append a new MitreTechniqueEntry to TECHNIQUE_CATALOGUE.
 *   2. No code changes required in MitreMapperService — it rebuilds
 *      its lookup index on first access.
 *
 * Sources: MITRE ATT&CK Enterprise v14 (https://attack.mitre.org)
 */
import type { MitreTechniqueEntry } from '../mitre-mapper.types.js';
export declare const TECHNIQUE_CATALOGUE: readonly MitreTechniqueEntry[];
//# sourceMappingURL=technique-catalogue.d.ts.map