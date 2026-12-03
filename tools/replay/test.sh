#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
cache=${REPLAY_BUILD_DIR:-"$root/app/build/startup-replay"}
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
p="$root/app/src/main/java/org/sidikkkkk/switchport"
javac --release 17 -d "$classes" "$p"/Nso*.java "$p/Lz4Block.java" "$p/StartupReplay.java" "$root/tools/StartupReplayTest.java"
java -Djava.library.path="$cache/host-jni" -cp "$classes" org.sidikkkkk.switchport.StartupReplayTest "$@"
