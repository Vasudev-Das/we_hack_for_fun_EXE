var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { Module } from '@nitrostack/core';
import { AssessTools } from './assess.tools.js';
import { AdStrikeDataService } from './adstrike-data.service.js';
import { MockAssessmentProvider } from './providers/mock.provider.js';
import { AssessmentEngineService } from './assessment-engine.service.js';
import { LdapModule } from '../ldap/ldap.module.js';
let AssessModule = class AssessModule {
};
AssessModule = __decorate([
    Module({
        name: 'assess',
        description: 'Discover Active Directory assets and validate exploitable attack paths',
        imports: [LdapModule],
        controllers: [AssessTools],
        providers: [
            // MockAssessmentProvider must be listed before AdStrikeDataService so the
            // DI container can resolve it when constructing AdStrikeDataService.
            MockAssessmentProvider,
            AdStrikeDataService,
            AssessTools,
            AssessmentEngineService
        ],
        exports: [
            // AdStrikeDataService is the public data surface for all other modules.
            // AssessmentEngineService is exported for OrchestrateModule integration (M-04).
            // MockAssessmentProvider is intentionally NOT exported — other modules depend
            // on the AdStrikeDataService facade, not on the provider implementation.
            AdStrikeDataService,
            AssessTools,
            AssessmentEngineService
        ]
    })
], AssessModule);
export { AssessModule };
//# sourceMappingURL=assess.module.js.map