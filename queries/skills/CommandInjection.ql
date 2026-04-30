/**
 * @name Command injection in clawhub.ai skill
 * @description User-controlled input flows unsanitized into an OS command execution
 *              function (exec, spawn, etc.), allowing arbitrary command execution.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id clawhub/command-injection
 * @tags security
 *       clawhub
 *       command-injection
 *       external/cwe/cwe-078
 *       external/cwe/cwe-088
 */

import javascript
import DataFlow::PathGraph
import lib.AIDataFlow
import lib.SkillSecurity

from CommandInjectionConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Command injection: user-controlled input from $@ reaches a shell execution function without sanitization. " +
  "An attacker could execute arbitrary OS commands.",
  source.getNode(), "this user-supplied parameter"
