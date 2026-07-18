var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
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
let AppModule = class AppModule {
};
AppModule = __decorate([
    McpApp({
        module: AppModule,
        server: {
            name: 'adstrike-server',
            version: '1.0.0'
        },
        logging: {
            level: 'info'
        }
    }),
    Module({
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
], AppModule);
export { AppModule };
//# sourceMappingURL=app.module.js.map