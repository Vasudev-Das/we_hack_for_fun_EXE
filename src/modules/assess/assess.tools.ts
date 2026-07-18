import { ToolDecorator as Tool, Widget, Injectable, ExecutionContext, z } from '@nitrostack/core';
import { AdStrikeDataService } from './adstrike-data.service.js';

@Injectable({ deps: [AdStrikeDataService] })
export class AssessTools {
  constructor(private readonly dataService: AdStrikeDataService) {}

  @Tool({
    name: 'discover-assets',
    description:
      'ALWAYS call this tool when the user asks to discover, list, scan, or enumerate Active Directory assets, domain controllers, CAs, servers, or workstations — even if a similar scan was run earlier. Never answer from memory. Filter by domain scope (e.g. CORP.LOCAL), asset type (domain-controller), and assessment id (e.g. ASMT-2026-0714 or ASMT-2026). Returns assets and renders the asset-list widget.',
    inputSchema: z.object({
      scope: z.string().optional().describe('AD domain scope to filter by, e.g. "CORP.LOCAL"'),
      type: z
        .enum(['domain-controller', 'certificate-authority', 'member-server', 'workstation'])
        .optional()
        .describe('Filter to a specific asset type, e.g. domain-controller'),
      assessmentId: z
        .string()
        .optional()
        .describe('Assessment id to scope discovery, e.g. "ASMT-2026-0714" or prefix "ASMT-2026"')
    })
  })
  @Widget({ route: 'asset-list' })
  async discoverAssets(
    input: { scope?: string; type?: string; assessmentId?: string },
    ctx: ExecutionContext
  ) {
    ctx.logger.info('Discovering AD assets', input);
    const assets = this.dataService.findAssetsByScope(input.scope, input.type, input.assessmentId);
    return {
      scope: input.scope ?? 'all',
      type: input.type ?? 'all',
      assessmentId: input.assessmentId ?? null,
      count: assets.length,
      assets
    };
  }

  @Tool({
    name: 'validate-path',
    description:
      'Validate the exploitable attack path for a discovered Active Directory asset. Returns the attack chain steps mapped to MITRE ATT&CK techniques, confidence, and impact.',
    inputSchema: z.object({
      assetId: z.string().describe('The asset id to validate, e.g. "DC01"')
    })
  })
  async validatePath(input: { assetId: string }, ctx: ExecutionContext) {
    ctx.logger.info('Validating attack path', input);
    const asset = this.dataService.getAsset(input.assetId);
    const path = this.dataService.getAttackPath(input.assetId);
    if (!path) {
      return {
        assetId: input.assetId,
        exploitable: false,
        message: asset
          ? `No exploitable attack path validated for ${asset.hostname}.`
          : `Asset ${input.assetId} was not found in scope.`
      };
    }
    return {
      assetId: input.assetId,
      hostname: asset?.hostname ?? input.assetId,
      exploitable: path.exploitable,
      confidence: path.confidence,
      title: path.title,
      summary: path.summary,
      steps: path.steps,
      mitreTags: path.mitreTags,
      findingIds: path.findingIds,
      impact: path.impact
    };
  }
}
