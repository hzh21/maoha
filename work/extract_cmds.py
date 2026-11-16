#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 apktool 的 smali 里挖出所有「命令号 -> 功能」对应关系。

原理：App 组包统一走 Lll;->a(I[B)[B（cmd, data）和 Lll;->a(II)[B（cmd, len），
调用前的 const/16 vX, 0xYY 就是命令字。按方法为单位跟踪寄存器里的常量。
"""
import os
import re
import sys

SMALI = sys.argv[1] if len(sys.argv) > 1 else "decoded/smali"

CONST = re.compile(r"^\s*const(?:/4|/16|/high16)?\s+(v\d+),\s*(0x[0-9a-fA-F]+|-?\d+)")
METHOD = re.compile(r"^\.method\s+(.*)$")
CALL = re.compile(r"invoke-static\s+\{(v\d+),\s*(v\d+)\},\s*Lll;->a\((?:I\[B|II)\)\[B")

rows = []
for root, _dirs, files in os.walk(SMALI):
    for fn in files:
        if not fn.endswith(".smali"):
            continue
        path = os.path.join(root, fn)
        cls = os.path.relpath(path, SMALI).replace(os.sep, "/")[:-6]
        method = ""
        regs = {}
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = METHOD.match(line)
                if m:
                    regs = {}
                    method = m.group(1)
                    continue
                m = CONST.match(line)
                if m:
                    try:
                        regs[m.group(1)] = int(m.group(2), 0)
                    except ValueError:
                        pass
                    continue
                m = CALL.search(line)
                if m:
                    cmd = regs.get(m.group(1))
                    if cmd is not None and 0 <= cmd <= 0xFFFF:
                        rows.append((cmd, cls, method))

# 去重
seen = set()
uniq = []
for cmd, cls, method in rows:
    key = (cmd, cls)
    if key in seen:
        continue
    seen.add(key)
    uniq.append((cmd, cls, method))

by_cmd = {}
for cmd, cls, method in uniq:
    by_cmd.setdefault(cmd, []).append((cls, method))

print("共 %d 个命令字，%d 处调用\n" % (len(by_cmd), len(uniq)))
for cmd in sorted(by_cmd):
    users = by_cmd[cmd]
    names = sorted({c.split("/")[-1] for c, _ in users})
    print("0x%02X (%d)  %s" % (cmd, cmd, ", ".join(names[:6]) + (" ..." if len(names) > 6 else "")))
    for c, meth in users[:3]:
        print("        %s :: %s" % (c, meth[:70]))
