#!/usr/bin/env bash
# Puts Apache Derby's embedded driver in test-harness/lib for the table-store specs.
set -euo pipefail
cd "$(dirname "$0")/../test-harness"

version=10.17.1.0
repo=https://repo1.maven.org/maven2/org/apache/derby
mkdir -p lib
curl -sSfL -o lib/derby.jar "$repo/derby/$version/derby-$version.jar"
curl -sSfL -o lib/derbyshared.jar "$repo/derbyshared/$version/derbyshared-$version.jar"
echo "Derby $version is in test-harness/lib"
