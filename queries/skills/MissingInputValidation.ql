/**
 * @name Missing input validation in clawhub.ai skill
 * @description A skill handler accepts parameters but does not validate them
 *              before use. Missing validation can lead to unexpected behavior
 *              and makes other injection attacks easier.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision medium
 * @id clawhub/missing-input-validation
 * @tags correctness
 *       clawhub
 *       validation
 *       external/cwe/cwe-20
 */

import javascript
import lib.ClawhubSkill

/**
 * A skill handler that uses the `params` parameter but does not
 * perform any validation (type checks, schema validation, etc.) on it.
 */
class SkillHandlerWithoutValidation extends SkillHandler {
  SkillHandlerWithoutValidation() {
    // The params parameter is accessed ...
    exists(DataFlow::PropRead read |
      read.getBase() = DataFlow::parameterNode(this.getParamsParam())
    ) and
    // ... but there is no validation call in the handler body
    not exists(DataFlow::CallNode call |
      call.getEnclosingFunction() = this and
      call.getCalleeName() = ["validate", "assert", "check", "verify", "isValid",
                               "validateSchema", "ajv", "joi", "yup", "zod"]
    ) and
    // And no typeof checks
    not exists(TypeofExpr toe |
      toe.getEnclosingFunction() = this
    ) and
    // And no explicit null/undefined checks
    not exists(EqualityTest eq |
      eq.getEnclosingFunction() = this and
      eq.getAnOperand() instanceof NullLiteral
    )
  }
}

from SkillHandlerWithoutValidation handler
select handler,
  "Missing input validation: skill handler accesses 'params' without validating the input. " +
  "Consider using a schema validator (e.g., zod, joi, ajv) to validate all input parameters."
