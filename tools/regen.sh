#!/bin/sh
# Regenerate every derived artefact from the CA.exe.c analysis dumps.
#
#   tools/stage_dispatch.py  -> tools/incoming_stage.json   (id -> handler chains)
#   tools/incoming2.py       -> tools/incoming2.json        (+ docs/02 §4-A)
#   tools/gen_docs_4a.py     -> docs/02 §4-A table
#   tools/apply_overrides.py -> folds overrides.json into incoming2/outgoing3
#   tools/gen_opcode_ts.py   -> server/src/protocol/opcodes.ts
#   tools/gen_shapes_ts.py   -> server/src/protocol/shapes.ts
#   tools/purpose.py         -> tools/purpose.json  (per-id string/gate evidence)
#   tools/replies.py         -> tools/replies.json  (what the client sends back)
#   tools/protocol_atlas.py  -> docs/05-protocol-atlas.md
#   tools/inventory.py       -> tools/inventory.json (per-id knowledge grade)
#   tools/direction_diff.py  -> tools/direction_diff.json (+ docs/04-shared-ids.md)
#
# Hand corrections live in tools/overrides.json and are merged by
# apply_overrides.py (into the extraction tables) and gen_opcode_ts.py (into the
# server).  Editing the generated files directly gets reverted.  To withdraw a
# correction, move it to the `_removed` block of overrides.json with a reason -
# deleting the override alone leaves the old row in the table.
# Running this twice must produce no diff.
set -e
cd "$(dirname "$0")"
# pe.py resolves CA.exe relative to the *caller*, so run from the repo root.
cd ..
python3 tools/stage_dispatch.py > /dev/null
# vtbl_dispatch.json feeds stages.ts and the docs' slot table, and it was
# outside this chain: SLOT_IDS kept saying id 12 for slot +192 long after the
# subtract chain read v3 == 13, and nothing regenerated it to notice.
python3 tools/vtbl_dispatch.py > /dev/null
python3 tools/incoming2.py      > /dev/null
# Overrides must reach the extraction tables, not only opcodes.ts: cond_audit
# and verify_schema read incoming2.json directly, so a hand correction was
# invisible to them and they kept auditing the old value (ids 24/25).
python3 tools/apply_overrides.py > /dev/null
python3 tools/gen_opcode_ts.py
python3 tools/gen_shapes_ts.py
python3 tools/gen_docs_4a.py
python3 tools/purpose.py --json tools/purpose.json
python3 tools/replies.py --json tools/replies.json > /dev/null
python3 tools/protocol_atlas.py
# Coverage accounting is part of the chain so the numbers in docs 04 cannot
# quietly describe a tree that no longer exists.
python3 tools/inventory.py --json > /dev/null
python3 tools/direction_diff.py --json > /dev/null
python3 tools/direction_diff.py --md > /dev/null
# Self-check: every stored schema and every variant shape must still map to a
# real function in the dump.  This used to live outside regen.sh and rotted
# silently while the repo reported green, so it is now a hard gate.
python3 tools/verify_schema.py --strict > /dev/null
# schema_audit.json is asserted by schema_audit.test.ts.  It was hand-committed
# and kept listing ids 23/24/25 against sub_4DD3B1 after they were re-attributed.
python3 tools/schema_audit.py --json tools/schema_audit.json > /dev/null
# Bounded regression checks for four manually reviewed payload paths.
python3 tools/schema_body_check.py > /dev/null
# server_gap.py reads the running bun registry, so it is advisory only and is
# NOT part of the deterministic chain.
