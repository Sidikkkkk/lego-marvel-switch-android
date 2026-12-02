#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
javac --release 17 -d "$classes" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/Lz4Block.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/NsoDynamic.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/NsoHeader.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/NsoImportAudit.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/NsoRelocations.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/NsoStartupProbe.java" \
    "$root/app/src/main/java/org/sidikkkkk/switchport/StartupReplay.java" \
    "$root/tools/NsoHeaderTest.java"
java -cp "$classes" org.sidikkkkk.switchport.NsoHeaderTest "$@"
