# Release notes

`unreleased.md` collects changes that have not been published yet. During a
release, rename it to `<version>.md`, change its title to the same version, and
create a new `unreleased.md` for later work.

The Git tag must be `v<version>`, and `<version>` must match `Cargo.toml`. The
release workflow refuses a tag when any of these three values disagree.

Links in a note must be absolute `https://` URLs or in-page `#` anchors.
The note file becomes the body of the GitHub release, where a relative
link resolves against the release page and returns 404. To point at an
older note, link its release page, for example
`https://github.com/purge-cc/Warden/releases/tag/v0.43.0`.
