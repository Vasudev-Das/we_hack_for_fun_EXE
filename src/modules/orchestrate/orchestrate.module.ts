import { Module } from '@nitrostack/core';
import { OrchestrateTools } from './orchestrate.tools.js';
import { AssessModule } from '../assess/assess.module.js';
import { ReportModule } from '../report/report.module.js';

@Module({
  name: 'orchestrate',
  description:
    'Business-workflow orchestration for full authorized AD red-team assessments (reuses assess + report tools)',
  imports: [AssessModule, ReportModule],
  controllers: [OrchestrateTools]
})
export class OrchestrateModule {}
