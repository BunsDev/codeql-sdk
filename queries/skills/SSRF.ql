/**
 * @name Server-side request forgery (SSRF) in clawhub.ai skill
 * @description User-controlled input flows unsanitized into an HTTP request URL,
 *              allowing an attacker to make requests to internal services or
 *              arbitrary external hosts.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision medium
 * @id clawhub/ssrf
 * @tags security
 *       clawhub
 *       ssrf
 *       external/cwe/cwe-918
 */

import javascript
import DataFlow::PathGraph
import lib.AIDataFlow

from SSRFConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Server-side request forgery (SSRF): user-controlled input from $@ is used as an HTTP request URL. " +
  "Validate URLs against an allowlist of permitted hosts before making requests.",
  source.getNode(), "this user-supplied parameter"
