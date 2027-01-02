package ai.nullify.ide.terminal

import ai.nullify.ide.NullifyTerminal
import com.intellij.openapi.project.Project
import com.intellij.terminal.frontend.toolwindow.TerminalToolWindowTabsManager
import java.nio.file.Path

/** Opens the CLI in a tab of the IDE terminal. The tab runs the CLI itself and no shell. */
class PlatformTerminal(private val project: Project) : NullifyTerminal {
    override fun open(title: String, command: List<String>, folder: Path) {
        TerminalToolWindowTabsManager.getInstance(project).createTabBuilder()
            .shellCommand(command)
            .workingDirectory(folder.toString())
            .tabName(title)
            .requestFocus(true)
            .createTab()
    }
}
