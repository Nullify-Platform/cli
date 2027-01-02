package ai.nullify.ide.core

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser

/** Parses CLI output. Empty output and `null` read as null. */
fun parseJson(output: String): JsonElement? {
    val text = output.trim()
    if (text.isEmpty()) return null
    val value = try {
        JsonParser.parseString(text)
    } catch (e: JsonParseException) {
        throw CliException(CliErrorKind.BAD_OUTPUT, truncate(safeLine(e.message.orEmpty()), 200))
    }
    return value.takeUnless { it.isJsonNull }
}

internal fun JsonElement?.asObject(): JsonObject? = this as? JsonObject

internal fun JsonObject.obj(name: String): JsonObject? = get(name) as? JsonObject

internal fun JsonObject.array(name: String): JsonArray? = get(name) as? JsonArray

internal fun JsonObject.string(name: String): String {
    val value = get(name)
    return if (value != null && value.isJsonPrimitive && value.asJsonPrimitive.isString) value.asString else ""
}

internal fun JsonObject.bool(name: String): Boolean {
    val value = get(name)
    return value != null && value.isJsonPrimitive && value.asJsonPrimitive.isBoolean && value.asBoolean
}

internal fun JsonObject.int(name: String): Int? {
    val value = get(name)
    if (value == null || !value.isJsonPrimitive || !value.asJsonPrimitive.isNumber) return null
    return value.asDouble.takeIf { it == Math.rint(it) && it in -1e9..1e9 }?.toInt()
}
