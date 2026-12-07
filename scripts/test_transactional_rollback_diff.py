#!/usr/bin/env python3

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "transactional-rollback-diff.py"


def load_module():
    spec = importlib.util.spec_from_file_location("transactional_rollback_diff", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


OLD_RETURN_ON_ERROR = """
0xfffffe000a45cff0:  60 16 40 f9   ldr x0, [x19, #0x28]
0xfffffe000a45d014:  7e 45 00 94   bl  IOGPUGroupMemory::addMemoryFromResources(IOGPUResource**, unsigned int)
0xfffffe000a45d018:  f4 03 00 aa   mov x20, x0
0xfffffe000a45d01c:  a0 00 00 35   cbnz w0, loc_fffffe000a45d030
0xfffffe000a45d020:  e0 03 15 aa   mov x0, x21
0xfffffe000a45d024:  5e 4f 00 94   bl  IOGPUGroupMemory::getAllocationSize() const
0xfffffe000a45d030:  60 32 40 f9   ldr x0, [x19, #0x60]
0xfffffe000a45d034:  7d 63 40 94   bl  _IOLockUnlock
"""


NEW_ROLLBACK_ON_ERROR = """
0xfffffe000a469668:  60 16 40 f9   ldr x0, [x19, #0x28]
0xfffffe000a46968c:  db 45 00 94   bl  IOGPUGroupMemory::addMemoryFromResources(IOGPUResource**, unsigned int)
0xfffffe000a469690:  f4 03 00 aa   mov x20, x0
0xfffffe000a469694:  60 0b 00 34   cbz w0, loc_fffffe000a469800
0xfffffe000a469698:  d9 0b 00 34   cbz w25, loc_fffffe000a469810
0xfffffe000a46969c:  f4 0b 00 b9   str w20, [sp, #0x8]
0xfffffe000a4696a0:  14 00 80 d2   mov x20, #0
0xfffffe000a4696c4:  e9 0e 14 8b   add x9, x23, x20, lsl #0x3
0xfffffe000a4696c8:  29 01 40 f9   ldr x9, [x9]
0xfffffe000a46976c:  29 05 00 f1   subs x9, x9, #0x1
0xfffffe000a469770:  89 07 00 f9   str x9, [x28, #0x8]
0xfffffe000a469780:  10 00 40 f9   ldr x16, [x0]
0xfffffe000a469798:  10 09 3f d7   blraa x8, x16
0xfffffe000a46979c:  9f 03 00 f9   str xzr, [x28]
0xfffffe000a4697bc:  6b 01 13 0a   and w11, w11, w19
0xfffffe000a4697d8:  2a 59 2b f8   str x10, [x9, w11, uxtw #0x3]
0xfffffe000a4697dc:  a9 32 40 b9   ldr w9, [x21, #0x30]
0xfffffe000a4697e0:  29 05 00 51   sub w9, w9, #0x1
0xfffffe000a4697e4:  a9 32 00 b9   str w9, [x21, #0x30]
0xfffffe000a4697e8:  94 06 00 91   add x20, x20, #0x1
0xfffffe000a4697ec:  9f 02 19 eb   cmp x20, x25
0xfffffe000a4697f0:  a1 f6 ff 54   b.ne loc_fffffe000a4696c4
0xfffffe000a469800:  e0 03 17 aa   mov x0, x23
0xfffffe000a469804:  91 50 00 94   bl  IOGPUGroupMemory::getAllocationSize() const
0xfffffe000a469810:  60 32 40 f9   ldr x0, [x19, #0x60]
"""


class TransactionalRollbackDiffTests(unittest.TestCase):
    def test_detects_added_transactional_rollback(self):
        module = load_module()
        old = module.analyze(OLD_RETURN_ON_ERROR, "addMemoryFromResources")
        new = module.analyze(NEW_ROLLBACK_ON_ERROR, "addMemoryFromResources")
        result = module.classify(old, new)

        self.assertEqual(result["classification"], "transactional-rollback-added")
        self.assertFalse(old.rollback_loop_seen)
        self.assertTrue(new.rollback_loop_seen)
        self.assertTrue(new.input_array_iteration)
        self.assertTrue(new.state_decrement)
        self.assertTrue(new.slot_or_bitmap_clear)
        self.assertTrue(new.release_or_remove_call)

    def test_cli_emits_structured_json(self):
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "old.disass"
            new = Path(d) / "new.disass"
            old.write_text(OLD_RETURN_ON_ERROR)
            new.write_text(NEW_ROLLBACK_ON_ERROR)
            out = subprocess.check_output(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--old",
                    str(old),
                    "--new",
                    str(new),
                    "--callee-pattern",
                    "addMemoryFromResources",
                    "--json",
                ],
                text=True,
            )
        result = json.loads(out)
        self.assertEqual(result["classification"], "transactional-rollback-added")
        self.assertIn("transactional-rollback", result["lead_tags"])
        self.assertEqual(result["new"]["rollback_score"], 4)


if __name__ == "__main__":
    unittest.main()
