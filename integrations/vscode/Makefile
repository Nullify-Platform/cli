# nullify-vscode: the Nullify extension for VS Code, Cursor and Devin Desktop.
# Use `make <target>` to run common developer commands.

.PHONY: install lint test build package check

install:
	npm ci

lint: install
	npm run lint

test: install
	npm test

build: install
	npm run bundle

package: install
	npm run package

check: lint test package
