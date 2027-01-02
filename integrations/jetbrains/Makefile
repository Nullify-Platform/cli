# nullify-jetbrains: the Nullify plugin for JetBrains IDEs.
# Use `make <target>` to run common developer commands.

.PHONY: install lint test build package check

install:
	./gradlew dependencies --configuration compileClasspath

lint:
	./gradlew compileTestKotlin verifyPluginProjectConfiguration verifyPluginStructure

test:
	./gradlew test

build:
	./gradlew build

package:
	./gradlew buildPlugin

check:
	./gradlew build test buildPlugin verifyPlugin
