/**
 * @name Unsafe deserialization in clawhub.ai skill
 * @description User-controlled data is passed to JSON.parse() or another deserialization
 *              function without prior type validation, which may cause prototype pollution
 *              or other injection attacks.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 8.1
 * @precision medium
 * @id clawhub/unsafe-deserialization
 * @tags security
 *       clawhub
 *       deserialization
 *       external/cwe/cwe-502
 *       external/cwe/cwe-1321
 */

import javascript
import DataFlow::PathGraph
import lib.AIDataFlow

from UnsafeDeserializationConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Unsafe deserialization: user-controlled input from $@ is parsed without type validation. " +
  "Validate that the input is a string before calling JSON.parse(), and consider using a schema validator.",
  source.getNode(), "this user-supplied parameter"
