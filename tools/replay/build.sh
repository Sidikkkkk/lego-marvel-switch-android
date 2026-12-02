#!/bin/sh
# Linux build host. Android receives the arm64-v8a library, host tests use JNI.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
cache=${REPLAY_BUILD_DIR:-"$root/app/build/startup-replay"}
mkdir -p "$cache"
archive="$cache/unicorn-2.1.4.tar.gz"
if [ ! -f "$archive" ]; then
    curl --fail --location --retry 2 https://files.pythonhosted.org/packages/source/u/unicorn/unicorn-2.1.4.tar.gz -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
fi
echo "00567a70e323f749b419cd86bee4f9115beab7ebba32194581c090cbb7c59cff  $archive" | sha256sum -c -
tar xzf "$archive" -C "$cache"
src="$cache/unicorn-2.1.4/src"
mode=${1:-android}
target="$cache/$mode"
case "$mode" in
    android)
        sdk=${ANDROID_HOME:?Set ANDROID_HOME}
        ndk=${ANDROID_NDK_HOME:-"$sdk/ndk/28.2.13676358"}
        cmake=${REPLAY_CMAKE:-cmake}
        bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
        out="$root/app/src/main/jniLibs/arm64-v8a"
        set -- "-DCMAKE_TOOLCHAIN_FILE=$ndk/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24
        ;;
    host)
        cmake=${REPLAY_CMAKE:-cmake}
        out="$cache/host-jni"
        set --
        ;;
    *) echo "Use host or android" >&2; exit 2 ;;
esac
"$cmake" -S "$src" -B "$target" -G Ninja "$@" -DCMAKE_BUILD_TYPE=Release -DUNICORN_ARCH=aarch64 \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_SHARED_LIBS=OFF -DUNICORN_BUILD_TESTS=OFF -DUNICORN_INSTALL=OFF
"$cmake" --build "$target" --parallel "${REPLAY_JOBS:-4}"
mkdir -p "$out"
if [ "$mode" = android ]; then
    "$bin/aarch64-linux-android24-clang" -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC -fvisibility=hidden \
        -I"$src/include" "$root/tools/replay/startup_replay.c" "$target/libunicorn.a" \
        -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384 -lm -ldl -o "$out/libstartup_replay.so"
    "$bin/llvm-strip" --strip-unneeded "$out/libstartup_replay.so"
    assets="$root/app/src/main/assets/startup-replay-source"
    mkdir -p "$assets"
    cp "$archive" "$assets/"
    cp "$src/qemu/COPYING" "$assets/GPL-2.txt"
    tar czf "$assets/project-source.tar.gz" -C "$root" LICENSE README.md settings.gradle app/build.gradle \
        app/src/main/AndroidManifest.xml app/src/main/java tools .github/workflows/android.yml
else
    cc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC -fvisibility=hidden \
        -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$src/include" \
        "$root/tools/replay/startup_replay.c" "$target/libunicorn.a" -Wl,--exclude-libs,ALL -lm -ldl -pthread \
        -o "$out/libstartup_replay.so"
fi
