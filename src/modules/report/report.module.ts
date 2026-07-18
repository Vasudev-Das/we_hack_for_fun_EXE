import { Module } from '@nitrostack/core';
import { ReportTools } from './report.tools.js';
import { AssessModule } from '../assess/assess.module.js';
import { MitreModule } from '../mitre/mitre.module.js';
import { RemediationModule } from '../remediation/remediation.module.js';
import { AttackGraphModule } from '../attack-graph/attack-graph.module.js';
import { ReportEngineService } from './report-engine.service.js';

@Module({
  name: 'report',
  description: 'Correlate findings into privilege-escalation chains and generate remediation plans',
  imports: [AssessModule, MitreModule, RemediationModule, AttackGraphModule],
  controllers: [ReportTools],
  providers: [ReportTools, ReportEngineService],
  exports: [ReportTools, ReportEngineService]
})
export class ReportModule {}
