#!/bin/bash
#
# Release pqscan: shows the latest release, proposes the next version,
# runs the checks, tags, pushes the tag and runs GoReleaser.
#
# Usage: scripts/release.sh [--dry-run]
#   --dry-run  run every check and show the proposed version, then stop
#              before tagging; repository state problems become warnings.
#
# The GitHub token is taken from the GitHub CLI keyring (`gh auth login`),
# or from GITHUB_TOKEN if already set in the environment.

set -euo pipefail

REPO="marco-introini/pqscan"
RELEASE_BRANCH="main"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33mWarning:\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

DRY_RUN=false
case "${1:-}" in
    "") ;;
    --dry-run) DRY_RUN=true ;;
    *) fail "unknown option '$1' (usage: $0 [--dry-run])" ;;
esac

# Repository state problems block a real release but not a dry run.
state_fail() {
    if $DRY_RUN; then warn "$* (ignored in dry run)"; else fail "$*"; fi
}

cd "$(git rev-parse --show-toplevel)"

for tool in git gh goreleaser go; do
    command -v "$tool" >/dev/null || fail "'$tool' is not installed"
done

# --- Repository state ---------------------------------------------------------

BRANCH=$(git branch --show-current)
[ "$BRANCH" = "$RELEASE_BRANCH" ] || state_fail "releases are made from '$RELEASE_BRANCH' (current branch: '$BRANCH')"

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    state_fail "there are uncommitted changes. Commit or stash them first."
fi

echo "Fetching origin..."
git fetch --quiet --tags origin "$RELEASE_BRANCH"

LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse "origin/$RELEASE_BRANCH")
if [ "$LOCAL" != "$REMOTE" ]; then
    AHEAD=$(git rev-list --count "origin/$RELEASE_BRANCH..HEAD")
    BEHIND=$(git rev-list --count "HEAD..origin/$RELEASE_BRANCH")
    state_fail "'$RELEASE_BRANCH' differs from origin ($AHEAD ahead, $BEHIND behind). Push or pull first."
fi

# --- Homebrew tap ----------------------------------------------------------------
# GoReleaser pushes the cask to the tap with the same token: check access now
# rather than after the tag is pushed.

TAP_REPO="marco-introini/homebrew-tap"
gh api "repos/$TAP_REPO" --jq '.permissions.push' 2>/dev/null | grep -q true \
    || state_fail "no push access to $TAP_REPO with the current GitHub login"

# --- Latest release -------------------------------------------------------------

LAST_TAG=$(git tag --list 'v[0-9]*' --sort=-v:refname | head -n 1)
LAST_RELEASE=$(gh release view --repo "$REPO" --json tagName,publishedAt \
    --template '{{.tagName}} (published {{timeago .publishedAt}})' 2>/dev/null || echo "none")

echo
bold "Latest tag:     ${LAST_TAG:-none}"
bold "Latest release: $LAST_RELEASE"

if [ -n "$LAST_TAG" ] && [[ "$LAST_RELEASE" != "$LAST_TAG "* ]]; then
    warn "tag $LAST_TAG has no matching GitHub release: a previous release may have failed."
fi

if [ -n "$LAST_TAG" ]; then
    COMMITS=$(git log --oneline --no-merges "$LAST_TAG..HEAD")
    if [ -z "$COMMITS" ]; then
        fail "no commits since $LAST_TAG: nothing to release."
    fi
    echo
    bold "Changes since $LAST_TAG ($(echo "$COMMITS" | wc -l | tr -d ' ') commits):"
    echo "$COMMITS" | sed 's/^/  /'
fi

# --- Next version -----------------------------------------------------------------

BASE=${LAST_TAG#v}
BASE=${BASE%%-*}
IFS=. read -r MAJOR MINOR PATCH <<< "${BASE:-0.0.0}"
NEXT_PATCH="$MAJOR.$MINOR.$((PATCH + 1))"
NEXT_MINOR="$MAJOR.$((MINOR + 1)).0"
NEXT_MAJOR="$((MAJOR + 1)).0.0"

echo
bold "Next version:"
echo "  1) $NEXT_PATCH   patch - bug fixes only"
echo "  2) $NEXT_MINOR   minor - new features, backwards compatible"
echo "  3) $NEXT_MAJOR   major - breaking changes"
echo "  or type a version (e.g. $NEXT_MINOR-rc.1)"
read -r -p "Choice [1]: " CHOICE

case "${CHOICE:-1}" in
    1) VERSION=$NEXT_PATCH ;;
    2) VERSION=$NEXT_MINOR ;;
    3) VERSION=$NEXT_MAJOR ;;
    *) VERSION=${CHOICE#v} ;;
esac

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    fail "'$VERSION' is not a valid semantic version (MAJOR.MINOR.PATCH[-PRERELEASE])"
fi

TAG="v$VERSION"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
    fail "tag $TAG already exists locally"
fi
if git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1; then
    fail "tag $TAG already exists on origin"
fi
if [ -n "$LAST_TAG" ] && [ "$(printf '%s\n%s\n' "$LAST_TAG" "$TAG" | sort -V | tail -n 1)" != "$TAG" ]; then
    fail "$TAG is not greater than the latest tag $LAST_TAG"
fi

# --- Checks before tagging ------------------------------------------------------------
# Everything that can fail runs before the tag is pushed, so a failed check
# never leaves a published tag without a release.

if [ -z "${GITHUB_TOKEN:-}" ]; then
    GITHUB_TOKEN=$(gh auth token 2>/dev/null) || fail "no GitHub token: run 'gh auth login' first"
fi
export GITHUB_TOKEN

echo
echo "Checking GoReleaser configuration..."
if ! CHECK_OUTPUT=$(goreleaser check 2>&1); then
    if grep -q "configuration is valid" <<< "$CHECK_OUTPUT"; then
        warn "GoReleaser configuration uses deprecated properties (see 'goreleaser check')"
    else
        echo "$CHECK_OUTPUT" >&2
        fail "invalid GoReleaser configuration"
    fi
fi

echo "Running tests..."
go vet ./... || fail "go vet failed"
go test ./... >/dev/null 2>&1 || fail "tests failed: run 'go test ./...' for details"

if $DRY_RUN; then
    echo
    bold "Dry run: all checks passed, $TAG would be released from $(git rev-parse --short HEAD)."
    exit 0
fi

echo
read -r -p "Release $TAG from $(git rev-parse --short HEAD)? [y/N] " CONFIRM
[[ "$CONFIRM" =~ ^[yYsS]$ ]] || { echo "Aborted."; exit 0; }

# --- Release ---------------------------------------------------------------------------

echo "Creating tag $TAG..."
git tag -a "$TAG" -m "Release $TAG"
git push origin "$TAG"

echo "Running GoReleaser..."
if ! goreleaser release --clean; then
    echo >&2
    warn "GoReleaser failed after $TAG was pushed. Fix the problem, then either:"
    echo "  - retry:  GITHUB_TOKEN=\$(gh auth token) goreleaser release --clean" >&2
    echo "  - or remove the tag: git push --delete origin $TAG && git tag -d $TAG" >&2
    exit 1
fi

rm -rf dist

echo
bold "Release $TAG completed: https://github.com/$REPO/releases/tag/$TAG"
