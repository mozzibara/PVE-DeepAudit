# v0.5.34 schema contract development notes

- Starting main SHA: `3b543d4060cefebe98b4a00d3f5b0f365ce86751`.
- The 29 v0.5.33 static metric/topology domains and all 768 generated field tests are retained.
- Five top-level envelopes: `summary`, `findings`, `coverage`, `adapters`, `evidence_manifest`.
- New source-anchored contracts declare container kinds and conservative field-level types.
- AST presence establishes **source evidence**, not producer runtime execution.
- New fields do not waive HMAC/secret masking. Any new envelope-only literal field
  is recognized only when its parent was the corresponding top-level envelope.
- Dynamic coverage-area names and unregistered nested fields are unverified, not
  automatically trusted; unrecognized values must remain protected.
- Runtime differential work and its executed-function counts are independent
  of these static contract candidates.
- A numeric or Boolean guest identity cannot be made safe by being numeric:
  invalid ID types must fail closed.
