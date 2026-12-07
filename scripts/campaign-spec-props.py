#!/usr/bin/env python3
import json
import sys
spec = json.load(open(sys.argv[1]))
print(spec.get("work_dir", ""))
print(spec.get("method", "parser-jackalope"))
print(spec.get("instrumentation", "frida"))
