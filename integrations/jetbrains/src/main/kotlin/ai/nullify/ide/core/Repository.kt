package ai.nullify.ide.core

import java.nio.file.Path

/** A git repository of the project. [name] is `owner/repo`, or empty when it has no readable remote. */
data class Repository(val root: Path, val name: String)

private val SCP_REMOTE = Regex("^[^/@]+@([^:/]+):(.+)$")
private val URL_REMOTE = Regex("^[a-zA-Z][a-zA-Z+.-]*://(?:[^/@]+@)?([^/:]+)(?::\\d+)?/(.+)$")
private val USER_INFORMATION = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)@")
private val OWNER_AND_NAME = Regex("(?:^|/)([^/]+)/([^/]+?)(?:\\.git)?/?$")

/** Reads `owner/repo` from an https, ssh or scp-style remote address. It returns an empty string for other text. */
fun repositoryName(remote: String): String {
    val address = remote.trim()
    val path = (SCP_REMOTE.find(address) ?: URL_REMOTE.find(address))?.groupValues?.get(2) ?: return ""
    val match = OWNER_AND_NAME.find(path) ?: return ""
    return "${match.groupValues[1]}/${match.groupValues[2]}"
}

/**
 * Returns a push address without its secrets, so that it can be an argument, which other programs can read. The CLI
 * looks only at the ssh user name and at whether there is a password, so its decision stays the same.
 */
fun hideCredentials(address: String): String = USER_INFORMATION.replace(address.trim()) { match ->
    val (scheme, user) = match.destructured
    val ssh = scheme.contains("ssh", ignoreCase = true)
    val name = if (ssh) user.substringBefore(':') else "hidden"
    when {
        ':' in user -> "$scheme://$name:hidden@"
        ssh -> match.value
        else -> "$scheme://"
    }
}
