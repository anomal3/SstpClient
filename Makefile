# SstpClient — convenience targets
.PHONY: all test project open build dmg release clean

DEVELOPMENT_TEAM ?= W9Z673792L
export DEVELOPMENT_TEAM

all: build

## Run the protocol-core unit tests (no signing needed)
test:
	cd SstpCore && swift test

## Generate the Xcode project
project:
	xcodegen generate

## Generate and open in Xcode
open: project
	open SstpClient.xcodeproj

## Build a Developer ID-signed Release .app into dist/
build:
	./scripts/build.sh

## Package dist/SstpClient.app into a signed DMG
dmg:
	./scripts/make-dmg.sh

## Full pipeline: build + notarize + DMG + notarize (ready for GitHub release)
release:
	./scripts/release.sh

clean:
	rm -rf build dist SstpClient.xcodeproj SstpCore/.build
