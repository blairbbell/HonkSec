# CobraChicken — Alert-Only Process-Tree EDR Classifier

Real-time / streaming alert-only process-tree EDR ingester paired with a formally
verified `#![total]` Rattle classifier (`cobrachicken-audit`) and zero-axiom AnTT proof.

- **Strictly alert-only:** Never kills processes or containers.
- **Compatible with:** Cilium Tetragon `process_exec` JSONL (includes alert-only
  `cobrachicken-tetragon-policy.yaml`) or a native zero-BTF `tracefs` fallback emitter.
