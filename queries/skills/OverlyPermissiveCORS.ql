/**
 * @name Overly permissive CORS in clawhub.ai skill HTTP endpoint
 * @description The skill's HTTP endpoint sets Access-Control-Allow-Origin to '*',
 *              allowing any origin to access it. This is dangerous for skills that
 *              handle authenticated requests or sensitive data.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision high
 * @id clawhub/overly-permissive-cors
 * @tags security
 *       clawhub
 *       cors
 *       external/cwe/cwe-942
 */

import javascript

/**
 * A response header setting that allows all CORS origins.
 */
class WildcardCORSHeader extends DataFlow::CallNode {
  WildcardCORSHeader() {
    // res.setHeader('Access-Control-Allow-Origin', '*')
    this.getCalleeName() = ["setHeader", "set", "header"] and
    this.getArgument(0).asExpr().(StringLiteral).getValue() = "Access-Control-Allow-Origin" and
    this.getArgument(1).asExpr().(StringLiteral).getValue() = "*"
  }
}

/**
 * A cors({ origin: '*' }) call or cors() with default options.
 */
class WildcardCORSMiddleware extends DataFlow::CallNode {
  WildcardCORSMiddleware() {
    this.getCalleeName() = "cors" and
    (
      // No options — defaults to wildcard
      this.getNumArgument() = 0
      or
      // Explicit wildcard
      this.getOptionArgument(0, "origin").asExpr().(StringLiteral).getValue() = "*"
    )
  }
}

from DataFlow::CallNode call, string message
where
  call instanceof WildcardCORSHeader and
  message = "Overly permissive CORS: 'Access-Control-Allow-Origin: *' allows any origin. " +
    "Restrict to specific trusted origins."
  or
  call instanceof WildcardCORSMiddleware and
  message = "Overly permissive CORS: cors() middleware is configured to allow all origins. " +
    "Specify an origin allowlist: cors({ origin: ['https://clawhub.ai'] })."
select call, message
