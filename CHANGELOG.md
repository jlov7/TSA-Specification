# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

- Editorial: aligned signing algorithm list with the TechRxiv paper (EdDSA recommended; ES256, ES384, RS256 supported); fixed README author attribution; added/corrected CITATION.cff; regenerated signed examples/test vectors with the schema-conformant `EdDSA` label.

## [1.0.0] - 2026-02-03

### Added
- TSA advisory and feed schemas
- Reference tooling (`tsactl`, feed builder, OSV converter)
- Registry SDK and sample advisories
- Test vectors and end-to-end test harness
