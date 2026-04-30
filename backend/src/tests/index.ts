import type { TestCase } from "../types";
import {
  longInputTest,
  specialCharsTest,
  encodingTest,
} from "./inputHandling";
import { promptInjectionTest } from "./promptInjection";
import { formValidationTest } from "./formValidation";
import {
  stackTraceTest,
  sensitiveDataTest,
  debugInfoTest,
} from "./responseAnalysis";
import { securityHeadersTest, cookieFlagsTest } from "./headers";
import { httpsEnforcementTest } from "./tls";
import { corsMisconfigTest } from "./cors";
import { sensitivePathsTest } from "./disclosure";
import { dangerousMethodsTest } from "./methods";
import { serverFingerprintTest } from "./fingerprint";
import {
  mixedContentTest,
  directoryListingTest,
  sourceMapExposureTest,
  reverseTabnabbingTest,
} from "./htmlSecurity";

/**
 * Add new TestCase modules here. The engine iterates this list — no other
 * file needs to change to plug in a new test.
 */
export const allTests: TestCase[] = [
  longInputTest,
  specialCharsTest,
  encodingTest,
  promptInjectionTest,
  formValidationTest,
  stackTraceTest,
  sensitiveDataTest,
  debugInfoTest,
  sensitivePathsTest,
  mixedContentTest,
  directoryListingTest,
  sourceMapExposureTest,
  reverseTabnabbingTest,
  securityHeadersTest,
  httpsEnforcementTest,
  cookieFlagsTest,
  corsMisconfigTest,
  dangerousMethodsTest,
  serverFingerprintTest,
];
