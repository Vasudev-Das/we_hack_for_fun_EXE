var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Module } from '@nitrostack/core';
import { OrchestrateTools } from './orchestrate.tools.js';
import { AssessModule } from '../assess/assess.module.js';
import { ReportModule } from '../report/report.module.js';
let OrchestrateModule = class OrchestrateModule {
};
OrchestrateModule = __decorate([
    Module({
        name: 'orchestrate',
        description: 'Business-workflow orchestration for full authorized AD red-team assessments (reuses assess + report tools)',
        imports: [AssessModule, ReportModule],
        controllers: [OrchestrateTools]
    })
], OrchestrateModule);
export { OrchestrateModule };
//# sourceMappingURL=orchestrate.module.js.map