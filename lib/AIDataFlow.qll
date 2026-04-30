/**
 * @name AIDataFlow
 * @description Data-flow library for tracking user-controlled data through
 * clawhub.ai AI skill execution pipelines. Models AI-specific sources,
 * sinks, and propagation steps including prompt construction and
 * response handling.
 */

import javascript
import semmle.javascript.dataflow.TaintTracking
import ClawhubSkill
import SkillSecurity

// -------------------------------------------------------------------------
// Skill parameter taint source
// -------------------------------------------------------------------------

/**
 * Taint source: any parameter received by a skill handler.
 * The `params` object and all its properties are user-controlled.
 */
class SkillInputSource extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node pred, DataFlow::Node succ) {
    // Destructuring: const { query, input } = params
    exists(DestructuringPattern pat, SkillHandler handler |
      pat.getEnclosingFunction() = handler and
      pred = DataFlow::parameterNode(handler.getParamsParam()) and
      succ.asExpr() = pat.getABindingPattern().getAVariable().getADeclaration()
    )
  }
}

// -------------------------------------------------------------------------
// Prompt injection taint configuration
// -------------------------------------------------------------------------

/**
 * Taint-tracking configuration for prompt injection:
 * tracks user input flowing into AI model prompt arguments.
 */
class PromptInjectionConfig extends TaintTracking::Configuration {
  PromptInjectionConfig() { this = "PromptInjectionConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof SkillParamSource
  }

  override predicate isSink(DataFlow::Node sink) {
    sink = getPromptArg(_)
    or
    // String template literals used as prompts
    exists(TemplateLiteral tl, AIModelCall call |
      tl = call.getArgument(0).asExpr() and
      sink.asExpr() = tl.getAnElement()
    )
    or
    // Concatenation result used as prompt
    exists(AddExpr add, AIModelCall call |
      add = call.getArgument(0).asExpr() and
      sink.asExpr() = add
    )
  }

  override predicate isSanitizer(DataFlow::Node sanitizer) {
    sanitizer instanceof SecuritySanitizer
  }
}

// -------------------------------------------------------------------------
// Command injection taint configuration
// -------------------------------------------------------------------------

/**
 * Taint-tracking configuration for command injection:
 * tracks user input flowing into OS command execution.
 */
class CommandInjectionConfig extends TaintTracking::Configuration {
  CommandInjectionConfig() { this = "CommandInjectionConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof SkillParamSource
  }

  override predicate isSink(DataFlow::Node sink) {
    sink instanceof CommandExecutionSink
  }

  override predicate isSanitizer(DataFlow::Node sanitizer) {
    sanitizer instanceof SecuritySanitizer
  }
}

// -------------------------------------------------------------------------
// Path traversal taint configuration
// -------------------------------------------------------------------------

/**
 * Taint-tracking configuration for path traversal:
 * tracks user input flowing into file-system operations.
 */
class PathTraversalConfig extends TaintTracking::Configuration {
  PathTraversalConfig() { this = "PathTraversalConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof SkillParamSource
  }

  override predicate isSink(DataFlow::Node sink) {
    sink instanceof FileSystemSink
  }

  override predicate isSanitizer(DataFlow::Node sanitizer) {
    sanitizer instanceof SecuritySanitizer
    or
    // path.join is a sanitizer if it normalizes the path
    exists(DataFlow::MethodCallNode call |
      call.getReceiver().asExpr().(Identifier).getName() = "path" and
      call.getMethodName() = "join" and
      sanitizer = call
    )
  }
}

// -------------------------------------------------------------------------
// SSRF taint configuration
// -------------------------------------------------------------------------

/**
 * Taint-tracking configuration for SSRF:
 * tracks user-controlled URLs flowing into HTTP requests.
 */
class SSRFConfig extends TaintTracking::Configuration {
  SSRFConfig() { this = "SSRFConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof SkillParamSource
  }

  override predicate isSink(DataFlow::Node sink) {
    sink instanceof SSRFSink
  }

  override predicate isSanitizer(DataFlow::Node sanitizer) {
    // URL validation
    exists(DataFlow::CallNode call |
      call.getCalleeName() = ["URL", "parseUrl", "validateUrl", "isValidUrl"] and
      sanitizer = call
    )
  }
}

// -------------------------------------------------------------------------
// Unsafe deserialization taint configuration
// -------------------------------------------------------------------------

/**
 * Taint-tracking configuration for unsafe JSON deserialization.
 */
class UnsafeDeserializationConfig extends TaintTracking::Configuration {
  UnsafeDeserializationConfig() { this = "UnsafeDeserializationConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof SkillParamSource
  }

  override predicate isSink(DataFlow::Node sink) {
    sink instanceof JsonParseSink
  }

  override predicate isSanitizer(DataFlow::Node sanitizer) {
    // String type-check before parsing
    exists(TypeofExpr toe |
      toe.getEnclosingStmt() instanceof IfStmt and
      sanitizer.asExpr() = toe
    )
  }
}
