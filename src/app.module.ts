import { McpApp, Module, ConfigModule } from '@nitrostack/core';
import { AssessModule } from './modules/assess/assess.module.js';
import { ReportModule } from './modules/report/report.module.js';
import { OrchestrateModule } from './modules/orchestrate/orchestrate.module.js';
import { AttackGraphModule } from './modules/attack-graph/attack-graph.module.js';
import { MitreModule } from './modules/mitre/mitre.module.js';
import { RemediationModule } from './modules/remediation/remediation.module.js';
import { LdapModule } from './modules/ldap/ldap.module.js';
import { SystemHealthCheck } from './health/system.health.js';

/**
 * Root Application Module — ADStrike
 *
 * AI-powered Active Directory Red Teaming MCP Server for authorized
 * enterprise security assessments.
 */
@McpApp({
  module: AppModule,
  server: {
    name: 'adstrike-server',
    version: '1.0.0'
  },
  logging: {
    level: 'info'
  }
})
@Module({
  name: 'app',
  description: 'ADStrike root application module',
  imports: [
    ConfigModule.forRoot(),
    AssessModule,
    ReportModule,
    OrchestrateModule,
    AttackGraphModule,
    MitreModule,
    RemediationModule,
    LdapModule
  ],
  providers: [
    SystemHealthCheck
  ]
})
export class AppModule {}
