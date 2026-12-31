# Evidence handling and publication boundary

1. Preserve authorized acquired EVTX files and the original manifest in a private evidence vault.
2. Recompute SHA-256 on acquired evidence before analysis. Compare against the recorded acquisition manifest.
3. Work on separate copies. Compare each copy to the original manifest and acquired copy. Do not overwrite conflicting copies.
4. Perform read-only offline event retrieval. Write generated reports outside both the acquired and working directories.
5. Recompute hashes at closeout and hash-inventory analysis artifacts. A mismatch stops the analysis until resolved.
6. Keep full evidence, manifests that reveal paths, original case documentation, evidence custody records, screenshots with private information, and host logs private.
7. Release only purpose-built derivatives that have been explicitly reviewed. The public CSVs retain aggregate quantities, case-relative times, selected non-personal record IDs, pseudonymous account labels, and generic software names. They do not include raw EVTX, messages, full paths, account names, addresses, or raw scripts.

An event record ID is scoped to its originating log. It is not a global timestamp or a unique cross-log key. Logged timestamps may shift when system time changes.

A successful hash comparison indicates byte consistency with a trusted reference. It is not a substitute for documenting collection context or verifying the provenance of the manifest. The original acquisition materials, raw screenshots, and actual hashed evidence are not included in the public release.
