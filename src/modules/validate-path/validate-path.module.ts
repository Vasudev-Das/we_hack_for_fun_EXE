import { Module } from '@nitrostack/core';
import { ValidatePathService } from './validate-path.service.js';

@Module({
  name: 'validate-path',
  description: 'Validate attack paths for assets using graph traversal (BFS)',
  providers: [ValidatePathService],
  exports: [ValidatePathService]
})
export class ValidatePathModule {}
