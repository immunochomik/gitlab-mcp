# Release convention

- Do not use an Unreleased section in CHANGELOG.md.
- Put completed changes under a concrete version and release date, and bump
  VERSION before committing them. Keep version examples in README.md aligned.
- Choose the version according to semantic versioning; new functionality gets
  a minor version bump.
- Rebuild the local binary after changing VERSION and verify its --version output.
