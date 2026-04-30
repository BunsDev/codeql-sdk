/**
 * JSON reporter — writes audit results as a structured JSON file.
 */

import * as fs from 'fs';
import { AuditResult } from '../types';

export function writeJsonReport(result: AuditResult, outputFile?: string): string {
  const json = JSON.stringify(result, null, 2);
  if (outputFile) {
    fs.writeFileSync(outputFile, json, 'utf-8');
  }
  return json;
}
