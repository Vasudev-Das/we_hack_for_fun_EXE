/**
 * Assessment Provider Interface — ADStrike
 *
 * Single source of truth for:
 *   1. All domain types used across the assess module and downstream consumers
 *      (AttackGraphService, ReportTools, OrchestrateTools).
 *   2. The IAssessmentProvider contract that every data-source adapter must
 *      implement.
 *
 * AdStrikeDataService re-exports every type defined here, so all existing
 * import statements throughout the codebase continue to work without change.
 *
 * Adding a new provider (LDAP, BloodHound, etc.):
 *   1. Create a class in this directory that implements IAssessmentProvider.
 *   2. Register it in AssessModule providers in place of MockAssessmentProvider.
 *   3. Update AdStrikeDataService's @Injectable({ deps: [...] }) to inject it.
 */
export {};
//# sourceMappingURL=assessment-provider.interface.js.map