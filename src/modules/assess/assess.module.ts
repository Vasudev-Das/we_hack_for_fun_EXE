import { Module } from '@nitrostack/core';
import { AssessTools } from './assess.tools.js';
import { AdStrikeDataService } from './adstrike-data.service.js';
import { MockAssessmentProvider } from './providers/mock.provider.js';
import { AssessmentEngineService } from './assessment-engine.service.js';
import { LdapModule } from '../ldap/ldap.module.js';

@Module({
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
export class AssessModule {}
