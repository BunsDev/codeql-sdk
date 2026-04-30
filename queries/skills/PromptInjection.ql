/**
 * @name Prompt injection in clawhub.ai skill
 * @description User-controlled input flows unsanitized into an AI model prompt,
 *              allowing an attacker to override system instructions or exfiltrate data.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.0
 * @precision high
 * @id clawhub/prompt-injection
 * @tags security
 *       correctness
 *       clawhub
 *       ai-security
 *       prompt-injection
 *       external/cwe/cwe-077
 *       external/cwe/cwe-094
 */

import javascript
import DataFlow::PathGraph
import lib.AIDataFlow
import lib.ClawhubSkill

from PromptInjectionConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Potential prompt injection: user-controlled input from $@ flows into an AI model prompt without sanitization. " +
  "An attacker may override system instructions or leak sensitive context.",
  source.getNode(), "this user-supplied parameter"
