/**
 * @name SkillSecurity
 * @description Security analysis helpers for clawhub.ai skill audits.
 * Provides sinks, sanitizers, and taint-tracking configurations
 * commonly needed across multiple security queries.
 */

import javascript
import ClawhubSkill

// -------------------------------------------------------------------------
// Credential / Secret detection
// -------------------------------------------------------------------------

/**
 * A string literal that looks like a secret or API key.
 * Matches common key formats: high-entropy strings, bearer tokens, etc.
 */
class CredentialLiteral extends StringLiteral {
  CredentialLiteral() {
    // OpenAI key format
    this.getValue().regexpMatch("sk-[A-Za-z0-9]{32,}")
    or
    // Anthropic key
    this.getValue().regexpMatch("sk-ant-[A-Za-z0-9\\-_]{40,}")
    or
    // Generic API key pattern (high entropy, long)
    this.getValue().regexpMatch("[A-Za-z0-9+/=]{32,}") and
    this.getValue().length() >= 32
    or
    // AWS-style keys
    this.getValue().regexpMatch("(AKIA|ASIA)[A-Z0-9]{16}")
    or
    // GitHub tokens
    this.getValue().regexpMatch("(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}")
    or
    // Bearer token pattern
    this.getValue().regexpMatch("Bearer [A-Za-z0-9\\-._~+/]+=*")
  }
}

/**
 * A variable or property name that suggests it holds a credential.
 */
predicate isCredentialName(string name) {
  (
    exists(VarDecl decl | name = decl.getName())
    or
    exists(PropAccess prop | name = prop.getPropertyName())
    or
    exists(DataFlow::PropWrite write | name = write.getPropertyName())
  ) and
  name.regexpMatch("(?i).*(password|passwd|pwd|secret|token|apikey|api_key|authkey|auth_key|private_key|access_key|credential|credentials|auth_token|bearer|client_secret).*")
}

/**
 * A hardcoded credential assignment — a variable with a credential-like
 * name whose initializer is a non-empty string literal.
 */
class HardcodedCredentialAssignment extends VarDecl {
  HardcodedCredentialAssignment() {
    isCredentialName(this.getName()) and
    exists(VariableDeclarator vd, StringLiteral s |
      vd.getBindingPattern() = this and
      s = vd.getInit() and
      s.getValue() != "" and
      // Exclude obvious placeholders
      not s.getValue().regexpMatch("(?i)(your[_-]?.*|placeholder|changeme|<.*>|\\$\\{.*\\}|xxx+|todo|fixme|example)")
    )
  }
}

// -------------------------------------------------------------------------
// Dangerous sink patterns
// -------------------------------------------------------------------------

/**
 * A call to exec/spawn-like functions that execute OS commands.
 */
class CommandExecutionSink extends DataFlow::Node {
  CommandExecutionSink() {
    exists(DataFlow::CallNode call |
      call.getCalleeName() = ["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"] and
      this = call.getArgument(0)
    )
    or
    // child_process module
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() = ["exec", "execSync", "spawn", "spawnSync"] and
      this = call.getArgument(0)
    )
  }
}

/**
 * A file-system path argument that could be exploited for path traversal.
 */
class FileSystemSink extends DataFlow::Node {
  FileSystemSink() {
    exists(DataFlow::MethodCallNode call |
      call.getReceiver().asExpr().(Identifier).getName() = "fs" and
      call.getMethodName() = ["readFile", "readFileSync", "writeFile", "writeFileSync",
                               "appendFile", "appendFileSync", "unlink", "unlinkSync",
                               "mkdir", "mkdirSync", "rmdir", "rmdirSync",
                               "readdir", "readdirSync", "stat", "statSync",
                               "access", "accessSync", "open", "openSync"] and
      this = call.getArgument(0)
    )
  }
}

/**
 * An HTTP request URL that could be used for SSRF.
 */
class SSRFSink extends DataFlow::Node {
  SSRFSink() {
    exists(DataFlow::CallNode call |
      call.getCalleeName() = ["fetch", "request", "get", "post"] and
      this = call.getArgument(0)
    )
    or
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() = ["get", "post", "put", "delete", "request"] and
      this = call.getArgument(0)
    )
  }
}

/**
 * A JSON.parse call — unsafe deserialization if input is user-controlled.
 */
class JsonParseSink extends DataFlow::Node {
  JsonParseSink() {
    exists(DataFlow::MethodCallNode call |
      call.getReceiver().asExpr().(Identifier).getName() = "JSON" and
      call.getMethodName() = "parse" and
      this = call.getArgument(0)
    )
  }
}

// -------------------------------------------------------------------------
// Sanitizers
// -------------------------------------------------------------------------

/**
 * A sanitizer that validates or encodes data before use.
 */
class SecuritySanitizer extends DataFlow::Node {
  SecuritySanitizer() {
    // String encoding/escaping calls
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() = ["escape", "encode", "sanitize", "clean", "strip",
                               "htmlEncode", "htmlEscape", "encodeURIComponent",
                               "escapeHtml", "stripTags", "validate"] and
      this = call
    )
    or
    // Path normalization / resolution that checks for traversal
    exists(DataFlow::MethodCallNode call |
      call.getReceiver().asExpr().(Identifier).getName() = "path" and
      call.getMethodName() = ["resolve", "normalize"] and
      this = call
    )
    or
    // JSON.stringify is a sanitizer for object-to-string
    exists(DataFlow::MethodCallNode call |
      call.getReceiver().asExpr().(Identifier).getName() = "JSON" and
      call.getMethodName() = "stringify" and
      this = call
    )
  }
}

// -------------------------------------------------------------------------
// Rate-limit and auth checks
// -------------------------------------------------------------------------

/**
 * Detects whether a skill handler has any form of auth/rate-limit check.
 */
predicate hasAuthCheck(SkillHandler handler) {
  exists(IfStmt ifStmt, Expr condition |
    ifStmt.getContainer().getFunctionBoundary() = handler and
    condition = ifStmt.getCondition() and
    condition.toString().regexpMatch("(?i).*(auth|token|apikey|permission|role|authorized|authenticated).*")
  )
}

predicate hasRateLimitCheck(SkillHandler handler) {
  exists(IfStmt ifStmt, Expr condition |
    ifStmt.getContainer().getFunctionBoundary() = handler and
    condition = ifStmt.getCondition() and
    condition.toString().regexpMatch("(?i).*(rateLimit|rate_limit|throttle|quota|limit).*")
  )
}
