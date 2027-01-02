package ai.nullify.ide.core

import com.google.gson.JsonElement
import java.net.URI
import java.net.URISyntaxException
import java.net.URLEncoder

/** The sign-in state, read only from `nullify whoami`. The plugin never holds a token. */
data class Account(val signedIn: Boolean, val host: String = "", val organisation: String = "", val reason: String = "") {
    companion object {
        val SIGNED_OUT = Account(false)
    }
}

/** Reads the output of `nullify whoami -o json`. Anything that is not a clear signed-in answer is signed out. */
fun parseWhoami(data: JsonElement?): Account {
    val answer = data.asObject() ?: return Account(false, reason = "unreadable whoami output")
    val host = truncate(safeLine(answer.string("host")), 200)
    if (!answer.bool("authenticated") || host.isEmpty()) {
        return Account(false, host, reason = truncate(safeLine(answer.string("error")), 200))
    }
    return Account(true, host, truncate(safeLine(answer.string("org")), 200))
}

private val HOST_PATTERN =
    Regex("^(?:https://)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::\\d{1,5})?(?:/[A-Za-z0-9._~/-]{0,200})?$")
private val PLAIN_HOST = Regex("^[a-z0-9.-]+(?::\\d+)?(?:/[a-z0-9._~/-]*)?$")

/** Reports whether [host] is a host that the CLI takes, such as `acme.nullify.ai`. */
fun isValidHost(host: String): Boolean = HOST_PATTERN.matches(host.trim())

/** Returns the dashboard address of a Nullify host, or null when it cannot be worked out. [override] wins. */
fun dashboardUrl(host: String, override: String): String? {
    if (override.isNotBlank()) return override.trim().trimEnd('/').takeIf(::isHttpsUrl)

    val address = host.trim().lowercase().removePrefix("https://").trimEnd('/')
    if (!PLAIN_HOST.matches(address)) return null
    val authority = address.substringBefore('/')
    val name = authority.substringBefore(':')
    if (name.contains('.') && name != "nullify.ai" && !name.endsWith(".nullify.ai")) {
        val path = address.removePrefix(authority)
        return if (path.isEmpty()) "https://${authority.removePrefix("api.")}" else "https://$authority${path.removeSuffix("/api")}"
    }
    if (address == "nullify.ai" || address == "api.nullify.ai") return "https://app.nullify.ai"
    val instance = address.removePrefix("api.")
    return "https://app." + if (instance.contains('.')) instance else "$instance.nullify.ai"
}

/** Returns the dashboard page of one finding. */
fun findingUrl(dashboard: String, id: String): String =
    "$dashboard/findings?id=${URLEncoder.encode(id, Charsets.UTF_8)}"

fun isHttpsUrl(text: String): Boolean = try {
    URI(text).let { it.scheme == "https" && !it.host.isNullOrEmpty() && it.userInfo == null }
} catch (_: URISyntaxException) {
    false
}
