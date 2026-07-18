import { ExecutionContext } from '@nitrostack/core';
import { AdStrikeDataService } from './adstrike-data.service.js';
export declare class AssessTools {
    private readonly dataService;
    constructor(dataService: AdStrikeDataService);
    discoverAssets(input: {
        scope?: string;
        type?: string;
        assessmentId?: string;
    }, ctx: ExecutionContext): Promise<{
        scope: string;
        type: string;
        assessmentId: string | null;
        count: number;
        assets: import("./adstrike-data.service.js").AdAsset[];
    }>;
    validatePath(input: {
        assetId: string;
    }, ctx: ExecutionContext): Promise<{
        assetId: string;
        exploitable: boolean;
        message: string;
        hostname?: undefined;
        confidence?: undefined;
        title?: undefined;
        summary?: undefined;
        steps?: undefined;
        mitreTags?: undefined;
        findingIds?: undefined;
        impact?: undefined;
    } | {
        assetId: string;
        hostname: string;
        exploitable: boolean;
        confidence: string;
        title: string;
        summary: string;
        steps: import("./adstrike-data.service.js").AttackPathStep[];
        mitreTags: string[];
        findingIds: string[];
        impact: string;
        message?: undefined;
    }>;
}
//# sourceMappingURL=assess.tools.d.ts.map