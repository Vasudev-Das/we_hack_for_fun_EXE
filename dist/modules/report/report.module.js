var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Module } from '@nitrostack/core';
import { ReportTools } from './report.tools.js';
import { AssessModule } from '../assess/assess.module.js';
import { MitreModule } from '../mitre/mitre.module.js';
import { RemediationModule } from '../remediation/remediation.module.js';
import { AttackGraphModule } from '../attack-graph/attack-graph.module.js';
import { ReportEngineService } from './report-engine.service.js';
let ReportModule = class ReportModule {
};
ReportModule = __decorate([
    Module({
        name: 'report',
        description: 'Correlate findings into privilege-escalation chains and generate remediation plans',
        imports: [AssessModule, MitreModule, RemediationModule, AttackGraphModule],
        controllers: [ReportTools],
        providers: [ReportTools, ReportEngineService],
        exports: [ReportTools, ReportEngineService]
    })
], ReportModule);
export { ReportModule };
//# sourceMappingURL=report.module.js.map