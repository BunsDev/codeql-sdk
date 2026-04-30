/**
 * @name Path traversal in clawhub.ai skill
 * @description User-controlled input flows unsanitized into a file-system operation,
 *              allowing an attacker to read or write files outside the intended directory.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.3
 * @precision high
 * @id clawhub/path-traversal
 * @tags security
 *       clawhub
 *       path-traversal
 *       external/cwe/cwe-022
 *       external/cwe/cwe-023
 */

import javascript
import DataFlow::PathGraph
import lib.AIDataFlow
import lib.SkillSecurity

from PathTraversalConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Path traversal: user-controlled input from $@ reaches a file-system operation. " +
  "Use path.resolve() with a whitelist, or validate that the path stays within a safe base directory.",
  source.getNode(), "this user-supplied parameter"
