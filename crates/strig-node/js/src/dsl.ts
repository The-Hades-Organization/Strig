// The policy language over the native module or wasm. The binding functions return
// `{ ok, value }` or `{ ok: false, code, message, diagnostics }`; here the error becomes an `Error` with
// `code` and `diagnostics`, the same in both targets.
import type {
  DslDiagnostic,
  DslError,
  NativePolicyLanguageApi,
  PolicyDiff,
  PolicyDiffOptions,
  PolicyDocument,
  PolicyLanguage,
  PolicyLanguageApi,
  PolicyLintFinding,
  PolicyLintOptions,
  PolicySource,
  PolicyTestFile,
  PolicyTestReport,
} from './index.js';

type DslResult<T> = { ok: true; value: T } | { ok: false; code: DslError['code']; message: string; diagnostics: DslDiagnostic[] };

type FileOption = { file?: string };

/** The binding's `dsl*` functions, native or wasm. */
export interface DslBinding {
  dslCompile(text: string, options?: FileOption): DslResult<PolicyDocument>;
  dslPrint(policy: PolicyDocument, language: PolicyLanguage): DslResult<string>;
  dslConvert(text: string, language: PolicyLanguage): DslResult<string>;
  dslFormat(text: string, options?: FileOption): DslResult<string>;
  dslIsFormatted(text: string, options?: FileOption): DslResult<boolean>;
  dslLoadProject(sources: PolicySource[]): DslResult<PolicyDocument>;
  dslRunTests(policy: PolicyDocument, tests: (PolicyTestFile | string)[]): DslResult<PolicyTestReport>;
  dslDiff(before: PolicyDocument, after: PolicyDocument, options?: PolicyDiffOptions): DslResult<PolicyDiff>;
  dslLint(policy: PolicyDocument, options?: PolicyLintOptions): DslResult<PolicyLintFinding[]>;
  dslLoadProjectDir?(dir: string): DslResult<PolicyDocument>;
}

function open<T>(result: DslResult<T>): T {
  if (result.ok) return result.value;
  const error = new Error(result.message) as DslError;
  error.code = result.code;
  error.diagnostics = result.diagnostics;
  throw error;
}

export function makeDsl(raw: DslBinding): PolicyLanguageApi & Partial<NativePolicyLanguageApi> {
  const dsl: PolicyLanguageApi & Partial<NativePolicyLanguageApi> = {
    compile: (text, options) => open(raw.dslCompile(text, options)),
    print: (policy, language) => open(raw.dslPrint(policy, language)),
    convert: (text, language) => open(raw.dslConvert(text, language)),
    format: (text, options) => open(raw.dslFormat(text, options)),
    isFormatted: (text, options) => open(raw.dslIsFormatted(text, options)),
    loadProject: (sources) => open(raw.dslLoadProject(sources)),
    runTests: (policy, tests) => open(raw.dslRunTests(policy, tests)),
    diff: (before, after, options) => open(raw.dslDiff(before, after, options)),
    lint: (policy, options) => open(raw.dslLint(policy, options)),
  };
  // Only the native module reads a directory: wasm has no IO.
  const loadProjectDir = raw.dslLoadProjectDir;
  if (typeof loadProjectDir === 'function') {
    dsl.loadProjectDir = (dir) => open(loadProjectDir.call(raw, dir));
  }
  return dsl;
}
