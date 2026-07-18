import { Module } from '@nitrostack/core';
import { ChainFindingsService } from './chain-findings.service.js';

@Module({
  name: 'chain-findings',
  description: 'Correlate individual findings into privilege attack chains',
  providers: [ChainFindingsService],
  exports: [ChainFindingsService]
})
export class ChainFindingsModule {}
