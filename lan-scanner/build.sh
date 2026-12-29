#!/bin/bash
# Builds the packages into lan-scanner/build/out. Runs on Linux.
#
#   ./build.sh desktop    Windows setup and zip, and Linux tar.gz, each with its own Java runtime
#   ./build.sh android    APK, signed if KEYSTORE is set
#
# packaging/logo.jpg becomes the app icon and is shown in the corner of the window.
#
# Tools:    JDK 21, zip, imagemagick, gcc-mingw-w64-x86-64, nsis, aapt (with aapt2), zipalign, apksigner
# Settings: JNA=jna-5.9.0.jar
#           JDK_WINDOWS, JDK_LINUX  unpacked Temurin JDKs of the same version
#           ANDROID_JAR             android.jar of platform 34
#           R8                      r8.jar
#           KEYSTORE, KEYSTORE_PASS signing key; updates only install over a version signed with the same key
set -euo pipefail
cd "$(dirname "$0")"
VERSION=1.7
OUT=$PWD/build/out
mkdir -p "$OUT"

# logo SIZE FILE: a rounded square. The thin lines of the whole logo blur when small, so small sizes show only the face.
logo() {
	local crop=840x840+174+180 big=$(($1 * 8))
	[ "$1" -lt 48 ] || crop=1130x1130+27+27
	[ "${3:-}" != face ] || crop=840x840+174+180
	convert packaging/logo.jpg -crop $crop +repage -filter Lanczos -resize "$1x$1" \
		\( -size "${big}x$big" xc:black -fill white -draw "roundrectangle 0,0 $((big - 1)),$((big - 1)) $((big / 5)),$((big / 5))" -resize "$1x$1" \) \
		-alpha off -compose CopyOpacity -composite -strip "PNG32:$2"
}

desktop() {
	local W=$PWD/build/desktop
	rm -rf "$W"; mkdir -p "$W/classes"
	javac --release 21 -encoding UTF-8 -cp "$JNA" -d "$W/classes" core/lanscan/*.java desktop/lanscan/desktop/*.java
	cp core-res/makers.txt "$W/classes/"
	local size
	mkdir "$W/classes/logo"
	for size in 16 24 32 48 256; do logo $size "$W/classes/logo/$size.png"; done
	logo 64 "$W/classes/logo/corner.png" face
	# JNA is used on Windows only, so its other native libraries are left out
	(cd "$W/classes" && unzip -qo "$JNA" 'com/sun/jna/*.class' 'com/sun/jna/win32-x86-64/*' 'com/sun/jna/ptr/*' 'com/sun/jna/win32/*' 'com/sun/jna/internal/*')
	jar --create --file "$W/lanscanner.jar" --main-class lanscan.desktop.Main -C "$W/classes" .

	convert "$W"/classes/logo/{16,24,32,48,256}.png "$W/icon.ico"
	x86_64-w64-mingw32-windres -I "$W" packaging/launcher.rc -O coff -o "$W/launcher.res"
	x86_64-w64-mingw32-gcc -O2 -s -municode -mwindows packaging/launcher.c "$W/launcher.res" -o "$W/launcher.exe"

	local os
	for os in windows linux; do
		local home=$JDK_LINUX dir="$W/$os/LAN Scanner"
		[ $os = linux ] || home=$JDK_WINDOWS
		mkdir -p "$dir"
		"$JDK_LINUX/bin/jlink" --module-path "$home/jmods" --add-modules java.desktop,java.logging,jdk.unsupported,jdk.crypto.ec \
			--strip-debug --no-header-files --no-man-pages --compress zip-6 --output "$dir/runtime"
		cp "$W/lanscanner.jar" ../LICENSE README.md "$dir/"
	done
	cp "$W/launcher.exe" "$W/windows/LAN Scanner/LAN Scanner.exe"
	install -m 755 packaging/lan-scanner.sh "$W/linux/LAN Scanner/lan-scanner"
	rm -f "$OUT"/LAN-Scanner-*-{windows.zip,windows-setup.exe,linux.tar.gz}
	(cd "$W/windows" && zip -qr "$OUT/LAN-Scanner-$VERSION-windows.zip" .)
	makensis -V2 -DVERSION=$VERSION "-DFILES=$W/windows/LAN Scanner" "-DICON=$W/icon.ico" "-DOUT=$OUT/LAN-Scanner-$VERSION-windows-setup.exe" packaging/installer.nsi
	tar czf "$OUT/LAN-Scanner-$VERSION-linux.tar.gz" -C "$W/linux" "LAN Scanner"
}

android() {
	local W=$PWD/build/android apk="$OUT/LAN-Scanner-$VERSION-android.apk"
	rm -rf "$W"; mkdir -p "$W/classes" "$W/dex"
	cp -r android/res "$W/res"
	mkdir "$W/res/drawable-xxxhdpi"
	# launchers cut the icon to their own shape and show at most the middle two thirds; the background has the logo's color
	convert packaging/logo.jpg -resize 300x300 -background '#000008' -gravity center -extent 432x432 -strip "$W/res/drawable-xxxhdpi/icon_foreground.png"
	logo 128 "$W/res/drawable-xxxhdpi/logo.png" face
	aapt2 compile --dir "$W/res" -o "$W/res.zip"
	aapt2 link -I "$ANDROID_JAR" --manifest android/AndroidManifest.xml -o "$W/app.apk" "$W/res.zip"
	javac --release 11 -encoding UTF-8 -Xlint:-options -cp "$ANDROID_JAR" -d "$W/classes" core/lanscan/*.java android/lanscan/android/*.java
	java -cp "$R8" com.android.tools.r8.D8 --release --min-api 26 --lib "$ANDROID_JAR" --output "$W/dex" $(find "$W/classes" -name '*.class')
	cp core-res/makers.txt "$W/dex/"
	(cd "$W/dex" && zip -q ../app.apk classes.dex makers.txt)
	zipalign -f 4 "$W/app.apk" "$apk"
	[ -z "${KEYSTORE:-}" ] || apksigner sign --ks "$KEYSTORE" --ks-pass env:KEYSTORE_PASS "$apk"
	rm -f "$apk.idsig"
}

for target in "${@:-desktop}"; do $target; done
ls -lh "$OUT"
