import org.jetbrains.intellij.platform.gradle.TestFrameworkType
import org.jetbrains.intellij.platform.gradle.tasks.VerifyPluginTask.FailureLevel
import org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode

plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.intellij.platform")
}

group = "ai.nullify"
version = providers.gradleProperty("pluginVersion").get()

tasks.processResources {
    from("LICENSE") {
        into("META-INF")
    }
}

kotlin {
    jvmToolchain(25)
    compilerOptions {
        jvmDefault = JvmDefaultMode.NO_COMPATIBILITY
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    intellijPlatform {
        intellijIdea(providers.gradleProperty("platformVersion"))
        bundledPlugin("Git4Idea")
        bundledPlugin("org.jetbrains.plugins.terminal")
        testFramework(TestFrameworkType.Platform)
    }
}

intellijPlatform {
    pluginConfiguration {
        version = providers.gradleProperty("pluginVersion")
        changeNotes = provider {
            layout.projectDirectory.file("CHANGELOG.md").asFile.readText()
                .substringAfter("## ${project.version}\n").substringBefore("\n## ").trim().lines()
                .joinToString("<br>") { it.replace("&", "&amp;").replace("<", "&lt;") }
        }
        ideaVersion {
            sinceBuild = "262"
            untilBuild = provider { null }
        }
    }
    signing {
        certificateChain = providers.environmentVariable("CERTIFICATE_CHAIN")
        privateKey = providers.environmentVariable("PRIVATE_KEY")
        password = providers.environmentVariable("PRIVATE_KEY_PASSWORD")
    }
    publishing {
        token = providers.environmentVariable("PUBLISH_TOKEN")
    }
    pluginVerification {
        failureLevel = listOf(
            FailureLevel.COMPATIBILITY_PROBLEMS,
            FailureLevel.INTERNAL_API_USAGES,
            FailureLevel.INVALID_PLUGIN,
            FailureLevel.MISSING_DEPENDENCIES,
            FailureLevel.OVERRIDE_ONLY_API_USAGES,
            FailureLevel.NON_EXTENDABLE_API_USAGES,
        )
        ides {
            recommended()
        }
    }
}

val checkReleaseTag by tasks.registering {
    description = "Fails when the release tag does not match pluginVersion."
    val tag = providers.gradleProperty("releaseTag")
    val expected = "ide-jetbrains-v${project.version}"
    doLast {
        check(tag.orNull == expected) { "The release tag '${tag.orNull}' does not match '$expected'." }
    }
}

val checkReleaseSecrets by tasks.registering {
    description = "Fails when a secret that signs or publishes the plugin is empty."
    val secrets = listOf("CERTIFICATE_CHAIN", "PRIVATE_KEY", "PRIVATE_KEY_PASSWORD", "PUBLISH_TOKEN")
        .associateWith { providers.environmentVariable(it).map(String::isNotBlank).orElse(false) }
    doLast {
        val missing = secrets.filterValues { !it.get() }.keys
        check(missing.isEmpty()) { "The ide-jetbrains-release environment has no value for ${missing.joinToString()}." }
    }
}

tasks.publishPlugin {
    dependsOn(checkReleaseSecrets)
}

tasks.signPlugin {
    mustRunAfter(checkReleaseSecrets)
    providers.gradleProperty("pluginArchive").orNull?.let { archiveFile = file(it) }
}
