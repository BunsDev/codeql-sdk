/**
 * @name Missing rate limiting in clawhub.ai skill
 * @description The skill handler does not implement any rate limiting or throttling,
 *              making it vulnerable to abuse and DoS attacks.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 4.0
 * @precision low
 * @id clawhub/missing-rate-limit
 * @tags security
 *       correctness
 *       clawhub
 *       availability
 *       external/cwe/cwe-770
 */

import javascript
import lib.ClawhubSkill
import lib.SkillSecurity

from SkillHandler handler
where not hasRateLimitCheck(handler)
select handler,
  "Missing rate limiting: this skill handler does not implement rate limiting or throttling. " +
  "Consider adding rate limit checks to prevent abuse and denial-of-service attacks."
