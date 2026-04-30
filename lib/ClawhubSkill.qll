/**
 * @name ClawhubSkill
 * @description Library for modeling clawhub.ai AI skill structure and entry points.
 *
 * clawhub.ai skills are Node.js modules that export a `handler` function.
 * They receive a `params` object with user-controlled input and typically
 * call external APIs or AI models.
 */

import javascript

/**
 * A clawhub.ai skill definition — a module that exports a `handler` function.
 */
class ClawhubSkill extends TopLevel {
  ClawhubSkill() {
    exists(Module mod |
      mod = this and
      exists(getHandlerExportValue(mod))
    )
  }

  /** Gets the CodeQL module corresponding to this skill source file. */
  Module getModule() { result = this }
}

/**
 * Gets a value exported from `module` as `handler`, covering ES modules,
 * `exports.handler = ...`, `module.exports.handler = ...`, and
 * `module.exports = { handler }`.
 */
private DataFlow::Node getHandlerExportValue(Module mod) {
  result = mod.getAnExportedValue("handler")
  or
  exists(ObjectExpr obj, Property prop |
    obj = mod.getABulkExportedNode().asExpr() and
    prop = obj.getPropertyByName("handler") and
    result = DataFlow::valueNode(prop.getInit())
  )
}

/**
 * The `handler` function within a clawhub.ai skill.
 */
class SkillHandler extends Function {
  SkillHandler() {
    exists(ClawhubSkill skill, DataFlow::Node value |
      value = getHandlerExportValue(skill.getModule()) and
      (
        value = DataFlow::valueNode(this)
        or
        value.asExpr().getUnderlyingValue() = this
      )
    )
  }

  /** Gets the `params` parameter of the handler (user-controlled input). */
  Parameter getParamsParam() {
    result = this.getParameter(0)
  }

  /** Gets the `context` parameter of the handler (execution context). */
  Parameter getContextParam() {
    result = this.getParameter(1)
  }
}

/**
 * A skill configuration object (skill.json or inline config).
 * These define the skill's metadata, permissions, and parameter schemas.
 */
class SkillConfig extends JsonObject {
  SkillConfig() {
    this.getFile().getBaseName() = "skill.json"
    or
    this.getFile().getBaseName() = "clawhub.config.json"
  }

  /** Gets the skill name. */
  string getName() {
    result = this.getPropValue("name").(JsonString).getValue()
  }

  /** Gets the declared permissions array. */
  JsonArray getPermissions() {
    result = this.getPropValue("permissions").(JsonArray)
  }

  /** Gets the parameter schema. */
  JsonObject getParameterSchema() {
    result = this.getPropValue("parameters").(JsonObject)
  }
}

/**
 * Source of user-controlled data entering a clawhub.ai skill.
 * This is the `params` argument passed to the skill handler.
 */
class SkillParamSource extends DataFlow::Node {
  SkillParamSource() {
    exists(SkillHandler handler |
      // Direct reference to the params parameter
      this = DataFlow::parameterNode(handler.getParamsParam())
      or
      // Property access on params (e.g., params.query, params.input)
      exists(DataFlow::PropRead read |
        read.getBase() = DataFlow::parameterNode(handler.getParamsParam()) and
        this = read
      )
    )
  }
}

/**
 * A reference to an external AI model call (OpenAI, Anthropic, etc.)
 */
class AIModelCall extends DataFlow::CallNode {
  AIModelCall() {
    // OpenAI API calls
    this.getCalleeName() = ["createCompletion", "createChatCompletion", "chat.completions.create"] or
    // Anthropic
    this.getCalleeName() = ["complete", "messages.create"] or
    // Generic LLM calls
    this.getCalleeName() = ["generate", "invoke", "predict", "query"] or
    // Hugging Face
    this.getCalleeName() = ["textGeneration", "summarization"]
  }
}

/**
 * Gets a user-supplied string that flows into an AI model prompt.
 */
DataFlow::Node getPromptArg(AIModelCall call) {
  result = call.getArgument(0) or
  result = call.getOptionArgument(0, "prompt") or
  result = call.getOptionArgument(0, "messages") or
  result = call.getOptionArgument(0, "input")
}
