/**
 * @name Sensitive data exposure in clawhub.ai skill
 * @description Sensitive data (credentials, tokens, PII) is logged or returned
 *              in a skill response, potentially exposing it to unintended parties.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id clawhub/sensitive-data-exposure
 * @tags security
 *       clawhub
 *       data-exposure
 *       external/cwe/cwe-200
 *       external/cwe/cwe-312
 */

import javascript
import lib.SkillSecurity

/**
 * A console.log / console.error / console.warn call that logs a credential-named variable.
 */
class CredentialLoggingCall extends DataFlow::CallNode {
  DataFlow::Node loggedNode;

  CredentialLoggingCall() {
    exists(string method |
      method = ["log", "error", "warn", "info", "debug"] and
      this = DataFlow::globalVarRef("console").getAMethodCall(method) and
      loggedNode = this.getAnArgument() and
      (
        isCredentialName(loggedNode.asExpr().(VarAccess).getName())
        or
        isCredentialName(loggedNode.asExpr().(PropAccess).getPropertyName())
      )
    )
  }

  DataFlow::Node getLoggedNode() { result = loggedNode }
}

/**
 * A skill response object that directly includes credential-named properties.
 */
class CredentialInResponse extends DataFlow::ObjectLiteralNode {
  string credPropName;

  CredentialInResponse() {
    exists(DataFlow::PropWrite pw |
      pw.getBase() = this and
      isCredentialName(pw.getPropertyName()) and
      credPropName = pw.getPropertyName()
    )
  }

  string getCredPropName() { result = credPropName }
}

from AstNode node, string message
where
  exists(CredentialLoggingCall logCall |
    node = logCall.asExpr() and
    message = "Sensitive data exposure: a credential-named variable '" +
      logCall.getLoggedNode().asExpr().(VarAccess).getName() +
      "' is being logged. Remove sensitive data from logs."
  )
  or
  exists(CredentialInResponse resp |
    node = resp.asExpr() and
    message = "Sensitive data exposure: the response object contains a property '" +
      resp.getCredPropName() +
      "' that may expose credentials or secrets to the caller."
  )
select node, message
