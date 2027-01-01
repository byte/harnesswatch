#!/bin/bash
# Build from the repository root. Never installs, activates or changes preferences.
set -euo pipefail
umask 077
host=org.harnesswatch.Companion
filter=$host.Filter
team=PREVIEW000
live=0
mode=preview
if [[ $# == 1 && $1 == --developer-id ]]; then
    team=${HW_TEAM:?Set HW_TEAM to the ten-character team identifier}
    [[ $team =~ ^[A-Z0-9]{10}$ ]] || { echo 'Invalid team identifier' >&2; exit 1; }
    : "${HW_IDENTITY:?Set HW_IDENTITY to a Developer ID Application identity}"
    : "${HW_HOST_PROFILE:?Supply the host profile}" "${HW_FILTER_PROFILE:?Supply the extension profile}"
    live=1
    mode=developer-id
elif [[ $# != 0 ]]; then
    echo 'Usage: ./build-macos.sh [--developer-id]' >&2
    exit 1
fi

out=.build/$mode
mkdir -p "$out"
stage=$(mktemp -d "$out/stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
# Keep staging private, but make a provisioned app readable by system services.
if ((live)); then umask 022; fi
app="$stage/HarnessWatch Companion.app"
ext="$app/Contents/Library/SystemExtensions/$filter.systemextension"
mkdir -p "$app/Contents/"{MacOS,Resources} "$ext/Contents/MacOS"
cp mac/loopback.json "$app/Contents/Resources/"

flags=(-mmacosx-version-min=15.0 -arch arm64 -arch x86_64 -Wall -Wextra -Werror -fobjc-arc -O2
       "-DHW_TEAM=@\"$team\"" "-DHW_LIVE=$live" mac/Rule.m -framework NetworkExtension
       -framework Foundation -framework Network -framework Security -lbsm)
xcrun clang "${flags[@]}" mac/Filter.m verify_filter.m -o "$stage/verify-filter"
codesign -f -s - -i org.harnesswatch.probe "$stage/verify-filter"
"$stage/verify-filter"
xcrun clang "${flags[@]}" mac/Filter.m mac/main.m -o "$ext/Contents/MacOS/Filter"
xcrun clang "${flags[@]}" mac/Companion.m -framework Cocoa -framework SystemExtensions -o "$app/Contents/MacOS/Companion"

bundle() {
    local dest=$1 id=$2 name=$3 kind=$4 profile=$5
    local info="$dest/Contents/Info.plist" ent="$stage/$name.entitlements"
    local extra='' permissions=''
    if [[ $kind == SYSX ]]; then
        extra="<key>NetworkExtension</key><dict>
          <key>NEMachServiceName</key><string>$team.$host.control</string>
          <key>NEProviderClasses</key><dict>
            <key>com.apple.networkextension.filter-data</key><string>HWFilter</string>
          </dict></dict>"
    else
        permissions='<key>com.apple.developer.system-extension.install</key><true/>
          <key>com.apple.security.files.user-selected.read-only</key><true/>'
    fi
    cat > "$info" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$name</string>
  <key>CFBundleIdentifier</key><string>$id</string>
  <key>CFBundleName</key><string>HarnessWatch $name</string>
  <key>CFBundleDisplayName</key><string>HarnessWatch $name</string>
  <key>CFBundlePackageType</key><string>$kind</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSSystemExtensionUsageDescription</key>
  <string>Test a temporary TCP rule for one signed executable on loopback.</string>
  $extra
</dict></plist>
EOF
    cat > "$ent" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.application-identifier</key><string>$team.$id</string>
  <key>com.apple.developer.team-identifier</key><string>$team</string>
  <key>com.apple.developer.networking.networkextension</key>
  <array><string>content-filter-provider-systemextension</string></array>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.application-groups</key><array><string>$team.$host</string></array>
  $permissions
</dict></plist>
EOF
    plutil -lint "$info" "$ent"
    if ((live)); then
        security cms -D -i "$profile" -o "$stage/$name.plist"
        [[ $(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$stage/$name.plist") == "$team.$id" ]] || {
            echo "Wrong provisioning profile for $id" >&2; exit 1;
        }
        cp "$profile" "$dest/Contents/embedded.provisionprofile"
        codesign -f -s "$HW_IDENTITY" --timestamp --options runtime --entitlements "$ent" "$dest"
        codesign --verify -R="anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\" and identifier \"$id\"" "$dest"
    else
        codesign -f -s - --options runtime "$dest"
    fi
    codesign --verify --strict --all-architectures "$dest"
}

bundle "$ext" "$filter" Filter SYSX "${HW_FILTER_PROFILE:-}"
bundle "$app" "$host" Companion APPL "${HW_HOST_PROFILE:-}"
codesign --verify --deep --strict --all-architectures "$app"
rm -rf "$out/HarnessWatch Companion.app"
mv "$app" "$stage/verify-filter" "$out/"
echo "Built $out/HarnessWatch Companion.app (not installed)"
