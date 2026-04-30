/**
 * @name Insecure API call in clawhub.ai skill
 * @description The skill makes an HTTP request over plain HTTP instead of HTTPS,
 *              or disables TLS certificate verification, exposing data in transit.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.4
 * @precision high
 * @id clawhub/insecure-api-call
 * @tags security
 *       clawhub
 *       network
 *       external/cwe/cwe-319
 *       external/cwe/cwe-295
 */

import javascript

/**
 * A string literal URL that uses plain HTTP.
 */
class InsecureUrlLiteral extends StringLiteral {
  InsecureUrlLiteral() {
    this.getValue().regexpMatch("http://.*") and
    // Exclude localhost / development addresses
    not this.getValue().regexpMatch("http://(localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0)(:\\d+)?.*")
  }
}

/**
 * A call that disables TLS/SSL certificate validation.
 */
class InsecureTLSConfig extends DataFlow::ObjectLiteralNode {
  InsecureTLSConfig() {
    // { rejectUnauthorized: false }
    exists(DataFlow::PropWrite pw |
      pw.getPropertyName() = "rejectUnauthorized" and
      pw.getRhs().asExpr().(BooleanLiteral).getValue() = "false" and
      pw.getBase() = this
    )
    or
    // { checkServerIdentity: () => undefined }
    exists(DataFlow::PropWrite pw |
      pw.getPropertyName() = "checkServerIdentity" and
      pw.getBase() = this
    )
  }
}

from AstNode node, string message
where
  exists(InsecureUrlLiteral url |
    node = url and
    message = "Insecure API call: the URL '" + url.getValue() +
      "' uses plain HTTP. Use HTTPS to protect data in transit."
  )
  or
  exists(InsecureTLSConfig cfg |
    node = cfg.asExpr() and
    message = "TLS verification disabled: 'rejectUnauthorized: false' disables certificate " +
      "validation, making the connection vulnerable to man-in-the-middle attacks."
  )
select node, message
