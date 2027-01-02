package ai.nullify.ide

import ai.nullify.ide.core.MAX_FINDINGS
import com.intellij.openapi.components.BaseState
import com.intellij.openapi.components.RoamingType
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.SimplePersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.service

/**
 * The settings of the plugin. They belong to the application and stay on this computer, so a project cannot change
 * which program runs.
 */
@Service(Service.Level.APP)
@State(name = "ai.nullify.ide", storages = [Storage("nullify.xml", roamingType = RoamingType.DISABLED)])
class NullifySettings : SimplePersistentStateComponent<NullifySettings.Values>(Values()) {
    class Values : BaseState() {
        var cliPath by string("")
        var dashboardUrl by string("")
        var showInEditor by property(true)
        var scanSecrets by property(true)
        var checkPackages by property(true)
        var checkCommits by property(true)
        var checkPushes by property(true)
        var findingsLimit by property(DEFAULT_LIMIT)
    }

    val findingsLimit: Int get() = state.findingsLimit.coerceIn(1, MAX_FINDINGS)

    companion object {
        private const val DEFAULT_LIMIT = 500

        fun getInstance(): NullifySettings = service()
    }
}
