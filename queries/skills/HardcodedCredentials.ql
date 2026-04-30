/**
 * @name Hardcoded credentials in clawhub.ai skill
 * @description A secret, API key, or password is hardcoded directly in the skill
 *              source code. This exposes the credential to anyone with access to
 *              the repository or the distributed skill package.
 * @kind problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id clawhub/hardcoded-credentials
 * @tags security
 *       clawhub
 *       credentials
 *       external/cwe/cwe-798
 *       external/cwe/cwe-259
 */

import javascript
import lib.SkillSecurity

from HardcodedCredentialAssignment decl
select decl, "Hardcoded credential: '" + decl.getName() +
  "' appears to contain a secret. Use environment variables or a secrets manager instead."
