#!/usr/bin/env bash
#
# Checks that the package version, the changelog and the protocol version move together.
# The rules are described in VERSIONING.md; this script is what enforces them.
#
#   check-version.sh pr <base-ref>   A pull request, compared with the branch it targets.
#   check-version.sh release         Before tagging: the version in the tree is ready to release.
#   check-version.sh tag <tag>       After tagging: the tag names the version in the tree.
#
# Run it from the repository root. It only reads; it changes nothing.

set -euo pipefail

PROPS="Directory.Build.props"
CHANGELOG="CHANGELOG.md"
README="README.md"
PROTOCOL="LibEmiddle.Domain/Constants/ProtocolVersion.cs"

# Paths whose content ends up in a published package. A pull request that touches any of
# them changes what users install, so it must carry a new version.
SHIPPED='^(LibEmiddle/|LibEmiddle\.Domain/|LibEmiddle\.Abstractions/|runtimes/|Directory\.Build\.props$|Directory\.Build\.targets$|Directory\.Packages\.props$)'

fail() {
    # "::error::" makes GitHub show the message as an annotation on the run.
    echo "::error::$*"
    exit 1
}

# Prints the content of a file at a git ref, or from the working tree when the ref is empty.
content_of() {
    if [[ -n "$1" ]]; then
        git show "$1:$2"
    else
        cat "$2"
    fi
}

version_at() {
    content_of "$1" "$PROPS" |
        sed -n 's|.*<VersionPrefix>\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)</VersionPrefix>.*|\1|p' |
        head -1
}

# Prints "major.minor" of the wire protocol.
protocol_at() {
    local source major minor
    source=$(content_of "$1" "$PROTOCOL")
    major=$(sed -n 's|.*const int MAJOR_VERSION = \([0-9][0-9]*\);.*|\1|p' <<<"$source" | head -1)
    minor=$(sed -n 's|.*const int MINOR_VERSION = \([0-9][0-9]*\);.*|\1|p' <<<"$source" | head -1)
    echo "$major.$minor"
}

# Prints the body of the changelog section with the given title, e.g. "3.0.0" or "Unreleased".
changelog_section() {
    awk -v heading="## [$1]" '
        index($0, heading) == 1 { found = 1; next }
        found && /^## \[/       { exit }
        found                   { print }
    ' "$CHANGELOG"
}

has_text() {
    [[ -n "${1//[[:space:]]/}" ]]
}

require_changelog_section() {
    has_text "$(changelog_section "$1")" ||
        fail "$CHANGELOG has no '## [$1]' section with entries. Describe the release there."
}

require_single_version_source() {
    local stray
    stray=$(grep -rlE --include='*.csproj' '<(Version|VersionPrefix|PackageVersion|AssemblyVersion|FileVersion)>' . || true)
    [[ -z "$stray" ]] ||
        fail "The version is set only in $PROPS, but these project files set one too: $(tr '\n' ' ' <<<"$stray")"
}

# The README is packed into the package and is the first thing a user reads, so the version
# it states (in its badge and in its install command) must be the version being built.
require_readme_version() {
    local version="$1" stated
    stated=$(grep -oE '(badge/version-|LibEmiddle --version )[0-9]+\.[0-9]+\.[0-9]+' "$README" |
        grep -oE '[0-9]+\.[0-9]+\.[0-9]+$' | sort -u || true)
    [[ "$stated" == "$version" ]] ||
        fail "$README must state version $version in its version badge and its install command, but states: $(tr '\n' ' ' <<<"${stated:-no version}"). Update both."
}

check_pull_request() {
    local base="$1" new old changed
    new=$(version_at "")
    old=$(version_at "$base")
    [[ -n "$new" ]] || fail "$PROPS has no <VersionPrefix> of the form MAJOR.MINOR.PATCH."
    [[ -n "$old" ]] || fail "$base has no <VersionPrefix> in $PROPS to compare with."

    require_single_version_source
    require_readme_version "$new"

    changed=$(git diff --name-only "$base...HEAD")
    if [[ "$new" == "$old" ]]; then
        if grep -qE "$SHIPPED" <<<"$changed"; then
            fail "This pull request changes shipped code but leaves the version at $old. Raise <VersionPrefix> in $PROPS and add a '## [x.y.z]' section to $CHANGELOG."
        fi
        echo "No shipped code changed; the version stays at $old."
        return
    fi

    local old_major old_minor old_patch level
    IFS=. read -r old_major old_minor old_patch <<<"$old"
    case "$new" in
        "$((old_major + 1)).0.0")                 level="major" ;;
        "$old_major.$((old_minor + 1)).0")        level="minor" ;;
        "$old_major.$old_minor.$((old_patch + 1))") level="patch" ;;
        *)
            fail "<VersionPrefix> is $new but $base is at $old. The next version must be $old_major.$old_minor.$((old_patch + 1)) (patch), $old_major.$((old_minor + 1)).0 (minor) or $((old_major + 1)).0.0 (major)."
            ;;
    esac

    if git rev-parse --quiet --verify "refs/tags/v$new" >/dev/null; then
        fail "v$new has already been released (the tag exists). Choose the next version."
    fi

    require_changelog_section "$new"

    local newest
    newest=$(sed -n 's|^## \[\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)\].*|\1|p' "$CHANGELOG" | head -1)
    [[ "$newest" == "$new" ]] ||
        fail "The newest version section in $CHANGELOG is [$newest]; it must be [$new]."

    if has_text "$(changelog_section "Unreleased")"; then
        fail "$CHANGELOG still has entries under [Unreleased]. Move them into [$new]."
    fi

    if [[ "$level" != "major" ]] && changelog_section "$new" | grep -qE '^### (Breaking|Removed)'; then
        fail "The [$new] changelog section has a 'Breaking' or 'Removed' heading, which makes this a major release: the version must be $((old_major + 1)).0.0."
    fi

    local new_protocol old_protocol
    new_protocol=$(protocol_at "")
    old_protocol=$(protocol_at "$base")
    if [[ "${new_protocol%%.*}" != "${old_protocol%%.*}" && "$level" != "major" ]]; then
        fail "The protocol major version changed ($old_protocol to $new_protocol). Peers on the old one can no longer interoperate, so the package version must be $((old_major + 1)).0.0."
    fi
    if [[ "$new_protocol" != "$old_protocol" && "$level" == "patch" ]]; then
        fail "The protocol version changed ($old_protocol to $new_protocol), which a patch release must not do."
    fi

    echo "Version $old -> $new ($level release), protocol $new_protocol."
}

check_release() {
    local version
    version=$(version_at "")
    [[ -n "$version" ]] || fail "$PROPS has no <VersionPrefix> of the form MAJOR.MINOR.PATCH."

    require_single_version_source
    require_readme_version "$version"
    require_changelog_section "$version"

    if git rev-parse --quiet --verify "refs/tags/v$version" >/dev/null; then
        fail "v$version has already been released (the tag exists). Merge a pull request that raises the version first."
    fi

    echo "Version $version is ready to release."
}

check_tag() {
    local tag="$1" version
    version=$(version_at "")

    # A pre-release tag such as v3.1.0-rc1 releases the same version with a suffix.
    [[ "$tag" == "v$version" || "$tag" == "v$version-"* ]] ||
        fail "Tag $tag does not match <VersionPrefix> $version in $PROPS. Tag the commit that carries the version being released."

    require_single_version_source
    require_readme_version "$version"
    require_changelog_section "$version"

    echo "Tag $tag matches version $version."
}

case "${1:-}" in
    pr)
        [[ $# -eq 2 ]] || fail "usage: check-version.sh pr <base-ref>"
        check_pull_request "$2"
        ;;
    release)
        check_release
        ;;
    tag)
        [[ $# -eq 2 ]] || fail "usage: check-version.sh tag <tag>"
        check_tag "$2"
        ;;
    *)
        fail "usage: check-version.sh pr <base-ref> | release | tag <tag>"
        ;;
esac
