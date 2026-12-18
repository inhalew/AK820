#!/usr/bin/env python3

import ast
import os
import re
from typing import Dict, List, Tuple


def _safe_eval(expr: str, symbols: Dict[str, int]) -> int:
    expr = expr.strip()
    expr = re.sub(r"\b([0-9][0-9A-Fa-f]*)[hH]\b", r"0x\1", expr)
    expr = re.sub(r"'(.)'", lambda m: str(ord(m.group(1))), expr)

    def eval_node(node):
        if isinstance(node, ast.Expression):
            return eval_node(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in symbols:
                return symbols[node.id]
            raise ValueError(f"Unknown symbol: {node.id}")
        if isinstance(node, ast.UnaryOp):
            v = eval_node(node.operand)
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return +v
            if isinstance(node.op, ast.Invert):
                return ~v
            raise ValueError(f"Unsupported unary op: {node.op}")
        if isinstance(node, ast.BinOp):
            l, r = eval_node(node.left), eval_node(node.right)
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.FloorDiv):
                return l // r
            if isinstance(node.op, ast.BitAnd):
                return l & r
            if isinstance(node.op, ast.BitOr):
                return l | r
            if isinstance(node.op, ast.BitXor):
                return l ^ r
            if isinstance(node.op, ast.LShift):
                return l << r
            if isinstance(node.op, ast.RShift):
                return l >> r
            raise ValueError(f"Unsupported binary op: {node.op}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fn = node.func.id.upper()
            if len(node.args) != 1:
                raise ValueError(f"{fn}() expects 1 argument")
            val = eval_node(node.args[0])
            if fn == "LOW":
                return val & 0xFF
            if fn == "HIGH":
                return (val >> 8) & 0xFF
            raise ValueError(f"Unknown function: {fn}")
        raise ValueError(f"Unsupported expression node: {ast.dump(node)}")

    tree = ast.parse(expr, mode="eval")
    return eval_node(tree)


def _strip_comment(line: str) -> str:
    in_str = False
    quote = ""
    out = []
    for ch in line:
        if in_str:
            out.append(ch)
            if ch == quote:
                in_str = False
        else:
            if ch in ("'", '"'):
                in_str = True
                quote = ch
                out.append(ch)
            elif ch == ";":
                break
            else:
                out.append(ch)
    return "".join(out).strip()


def _split_operands(s: str) -> List[str]:
    if not s.strip():
        return []
    parts = []
    cur = []
    in_str = False
    quote = ""
    depth = 0
    for ch in s:
        if in_str:
            cur.append(ch)
            if ch == quote:
                in_str = False
        else:
            if ch in ("'", '"'):
                in_str = True
                quote = ch
                cur.append(ch)
            elif ch == "(":
                depth += 1
                cur.append(ch)
            elif ch == ")":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _parse_reg(op: str):
    u = op.upper()
    if len(u) == 2 and u[0] == "R" and u[1] in "01234567":
        return int(u[1])
    return None


def _parse_ind(op: str):
    u = op.upper()
    if u == "@R0":
        return 0
    if u == "@R1":
        return 1
    return None


def _rel_byte(target: int, next_pc: int, line_no: int) -> int:
    diff = target - next_pc
    if diff < -128 or diff > 127:
        raise ValueError(f"Line {line_no}: relative branch out of range ({diff}) to 0x{target:04X}")
    return diff & 0xFF


def _encode_insn(mnem: str, ops: List[str], pc: int, symbols: Dict[str, int], pass_num: int, line_no: int) -> bytes:
    m = mnem.upper()

    def val(s: str) -> int:
        if pass_num == 1:
            try:
                return _safe_eval(s, symbols)
            except Exception:
                return 0
        return _safe_eval(s, symbols)

    def imm(s: str) -> int:
        return val(s[1:]) & 0xFF
    if m == "NOP":
        return b"\x00"
    if m == "RET":
        return b"\x22"
    if m == "RETI":
        return b"\x32"
    if m == "JMP" and len(ops) == 1 and ops[0].upper() == "@A+DPTR":
        return b"\x73"
    if m == "MUL" and len(ops) == 1 and ops[0].upper() == "AB":
        return b"\xA4"
    if m == "DIV" and len(ops) == 1 and ops[0].upper() == "AB":
        return b"\x84"
    if m == "DA" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\xD4"
    if m == "SWAP" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\xC4"
    if m == "RR" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\x03"
    if m == "RRC" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\x13"
    if m == "RL" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\x23"
    if m == "RLC" and len(ops) == 1 and ops[0].upper() == "A":
        return b"\x33"
    if m == "LJMP":
        t = val(ops[0]) & 0xFFFF
        return bytes([0x02, (t >> 8) & 0xFF, t & 0xFF])
    if m == "LCALL":
        t = val(ops[0]) & 0xFFFF
        return bytes([0x12, (t >> 8) & 0xFF, t & 0xFF])
    if m == "AJMP":
        t = val(ops[0]) & 0xFFFF
        if pass_num == 2 and ((pc + 2) & 0xF800) != (t & 0xF800):
            raise ValueError(f"Line {line_no}: AJMP target 0x{t:04X} out of 2KB page from 0x{pc:04X}")
        return bytes([0x01 | (((t >> 8) & 0x07) << 5), t & 0xFF])
    if m == "ACALL":
        t = val(ops[0]) & 0xFFFF
        if pass_num == 2 and ((pc + 2) & 0xF800) != (t & 0xF800):
            raise ValueError(f"Line {line_no}: ACALL target 0x{t:04X} out of 2KB page from 0x{pc:04X}")
        return bytes([0x11 | (((t >> 8) & 0x07) << 5), t & 0xFF])
    if m in ("SJMP", "JC", "JNC", "JZ", "JNZ"):
        op_map = {"SJMP": 0x80, "JC": 0x40, "JNC": 0x50, "JZ": 0x60, "JNZ": 0x70}
        r = 0 if pass_num == 1 else _rel_byte(val(ops[0]), pc + 2, line_no)
        return bytes([op_map[m], r])
    if m in ("JB", "JNB", "JBC"):
        op_map = {"JBC": 0x10, "JB": 0x20, "JNB": 0x30}
        b = val(ops[0]) & 0xFF
        r = 0 if pass_num == 1 else _rel_byte(val(ops[1]), pc + 3, line_no)
        return bytes([op_map[m], b, r])
    if m == "DJNZ":
        rn = _parse_reg(ops[0])
        if rn is not None:
            r = 0 if pass_num == 1 else _rel_byte(val(ops[1]), pc + 2, line_no)
            return bytes([0xD8 + rn, r])
        d = val(ops[0]) & 0xFF
        r = 0 if pass_num == 1 else _rel_byte(val(ops[1]), pc + 3, line_no)
        return bytes([0xD5, d, r])
    if m == "CJNE":
        dst, src, tgt = ops[0].upper(), ops[1], ops[2]
        r = 0 if pass_num == 1 else _rel_byte(val(tgt), pc + 3, line_no)
        if dst == "A":
            if src.startswith("#"):
                return bytes([0xB4, imm(src), r])
            return bytes([0xB5, val(src) & 0xFF, r])
        rn = _parse_reg(dst)
        if rn is not None and src.startswith("#"):
            return bytes([0xB8 + rn, imm(src), r])
        ri = _parse_ind(dst)
        if ri is not None and src.startswith("#"):
            return bytes([0xB6 + ri, imm(src), r])
        raise ValueError(f"Line {line_no}: unsupported CJNE operands: {ops}")
    if m == "PUSH":
        return bytes([0xC0, val(ops[0]) & 0xFF])
    if m == "POP":
        return bytes([0xD0, val(ops[0]) & 0xFF])
    if m == "CLR":
        u = ops[0].upper()
        if u == "A":
            return b"\xE4"
        if u == "C":
            return b"\xC3"
        return bytes([0xC2, val(ops[0]) & 0xFF])
    if m == "SETB":
        u = ops[0].upper()
        if u == "C":
            return b"\xD3"
        return bytes([0xD2, val(ops[0]) & 0xFF])
    if m == "CPL":
        u = ops[0].upper()
        if u == "A":
            return b"\xF4"
        if u == "C":
            return b"\xB3"
        return bytes([0xB2, val(ops[0]) & 0xFF])
    if m == "INC":
        u = ops[0].upper()
        if u == "A":
            return b"\x04"
        if u == "DPTR":
            return b"\xA3"
        rn = _parse_reg(u)
        if rn is not None:
            return bytes([0x08 + rn])
        ri = _parse_ind(u)
        if ri is not None:
            return bytes([0x06 + ri])
        return bytes([0x05, val(ops[0]) & 0xFF])
    if m == "DEC":
        u = ops[0].upper()
        if u == "A":
            return b"\x14"
        rn = _parse_reg(u)
        if rn is not None:
            return bytes([0x18 + rn])
        ri = _parse_ind(u)
        if ri is not None:
            return bytes([0x16 + ri])
        return bytes([0x15, val(ops[0]) & 0xFF])
    if m == "MOVC":
        if ops[0].upper() == "A" and ops[1].upper() == "@A+DPTR":
            return b"\x93"
        if ops[0].upper() == "A" and ops[1].upper() == "@A+PC":
            return b"\x83"
        raise ValueError(f"Line {line_no}: unsupported MOVC operands: {ops}")
    if m == "MOVX":
        d, s = ops[0].upper(), ops[1].upper()
        if d == "A" and s == "@DPTR":
            return b"\xE0"
        if d == "@DPTR" and s == "A":
            return b"\xF0"
        if d == "A" and _parse_ind(s) is not None:
            return bytes([0xE2 + _parse_ind(s)])
        if _parse_ind(d) is not None and s == "A":
            return bytes([0xF2 + _parse_ind(d)])
        raise ValueError(f"Line {line_no}: unsupported MOVX operands: {ops}")
    if m == "MOV":
        dst, src = ops[0], ops[1]
        du, su = dst.upper(), src.upper()
        if du == "DPTR" and src.startswith("#"):
            v = val(src[1:]) & 0xFFFF
            return bytes([0x90, (v >> 8) & 0xFF, v & 0xFF])
        if du == "C":
            return bytes([0xA2, val(src) & 0xFF])
        if su == "C":
            return bytes([0x92, val(dst) & 0xFF])
        if du == "A":
            if src.startswith("#"):
                return bytes([0x74, imm(src)])
            rn = _parse_reg(su)
            if rn is not None:
                return bytes([0xE8 + rn])
            ri = _parse_ind(su)
            if ri is not None:
                return bytes([0xE6 + ri])
            return bytes([0xE5, val(src) & 0xFF])
        if su == "A":
            rn = _parse_reg(du)
            if rn is not None:
                return bytes([0xF8 + rn])
            ri = _parse_ind(du)
            if ri is not None:
                return bytes([0xF6 + ri])
            return bytes([0xF5, val(dst) & 0xFF])
        rn = _parse_reg(du)
        if rn is not None:
            if src.startswith("#"):
                return bytes([0x78 + rn, imm(src)])
            return bytes([0xA8 + rn, val(src) & 0xFF])
        ri = _parse_ind(du)
        if ri is not None:
            if src.startswith("#"):
                return bytes([0x76 + ri, imm(src)])
            return bytes([0xA6 + ri, val(src) & 0xFF])
        # dst is direct
        if src.startswith("#"):
            return bytes([0x75, val(dst) & 0xFF, imm(src)])
        rn_s = _parse_reg(su)
        if rn_s is not None:
            return bytes([0x88 + rn_s, val(dst) & 0xFF])
        ri_s = _parse_ind(su)
        if ri_s is not None:
            return bytes([0x86 + ri_s, val(dst) & 0xFF])
        return bytes([0x85, val(src) & 0xFF, val(dst) & 0xFF])
    alu_base = {
        "ADD": 0x20, "ADDC": 0x30, "SUBB": 0x90,
        "ORL": 0x40, "ANL": 0x50, "XRL": 0x60,
    }
    if m in alu_base:
        base = alu_base[m]
        du, src = ops[0].upper(), ops[1]
        if du == "C" and m in ("ORL", "ANL"):
            inv = src.startswith("/")
            b = val(src[1:] if inv else src) & 0xFF
            if m == "ORL":
                return bytes([0xA0 if inv else 0x72, b])
            return bytes([0xB0 if inv else 0x82, b])
        if du == "A":
            if src.startswith("#"):
                return bytes([base + 0x04, imm(src)])
            rn = _parse_reg(src)
            if rn is not None:
                return bytes([base + 0x08 + rn])
            ri = _parse_ind(src)
            if ri is not None:
                return bytes([base + 0x06 + ri])
            return bytes([base + 0x05, val(src) & 0xFF])
        if m in ("ORL", "ANL", "XRL"):
            d = val(ops[0]) & 0xFF
            if src.upper() == "A":
                return bytes([base + 0x02, d])
            if src.startswith("#"):
                return bytes([base + 0x03, d, imm(src)])
        raise ValueError(f"Line {line_no}: unsupported {m} operands: {ops}")
    if m == "XCH" and ops[0].upper() == "A":
        rn = _parse_reg(ops[1])
        if rn is not None:
            return bytes([0xC8 + rn])
        ri = _parse_ind(ops[1])
        if ri is not None:
            return bytes([0xC6 + ri])
        return bytes([0xC5, val(ops[1]) & 0xFF])
    if m == "XCHD" and ops[0].upper() == "A":
        ri = _parse_ind(ops[1])
        if ri is not None:
            return bytes([0xD6 + ri])

    raise ValueError(f"Line {line_no}: unknown or unsupported instruction '{mnem} {', '.join(ops)}'")


def _expand_includes(path: str, seen=None) -> List[Tuple[str, int, str]]:
    if seen is None:
        seen = set()
    abs_path = os.path.abspath(path)
    base_dir = os.path.dirname(abs_path)
    lines = []
    with open(abs_path, "r") as f:
        for idx, raw in enumerate(f, 1):
            stripped = _strip_comment(raw)
            m_inc = re.match(r'^INCLUDE\s+"([^"]+)"$', stripped, re.IGNORECASE)
            if m_inc:
                inc_path = os.path.join(base_dir, m_inc.group(1))
                lines.extend(_expand_includes(inc_path, seen))
            else:
                lines.append((abs_path, idx, stripped))
    return lines


def assemble_file(path: str, initial_symbols: Dict[str, int] = None) -> Tuple[List[Tuple[int, bytes]], Dict[str, int]]:
    lines = _expand_includes(path)
    symbols: Dict[str, int] = dict(initial_symbols or {})
    segments: List[Tuple[int, bytes]] = []

    for pass_num in (1, 2):
        pc = 0
        cur_start = None
        cur_buf = bytearray()
        segments = []

        def flush():
            nonlocal cur_start, cur_buf
            if cur_start is not None and len(cur_buf) > 0:
                segments.append((cur_start, bytes(cur_buf)))
            cur_start = None
            cur_buf = bytearray()

        for _, line_no, text in lines:
            if not text:
                continue
            m_equ = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+(EQU|BIT)\s+(.+)$", text, re.IGNORECASE)
            if m_equ:
                name, _, expr = m_equ.groups()
                try:
                    symbols[name] = _safe_eval(expr, symbols)
                except Exception:
                    if pass_num == 2:
                        raise
                continue
            while ":" in text:
                lbl, rest = text.split(":", 1)
                lbl_s = lbl.strip()
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", lbl_s):
                    symbols[lbl_s] = pc
                    text = rest.strip()
                else:
                    break
            if not text:
                continue
            parts = text.split(None, 1)
            mnem = parts[0].upper()
            ops = _split_operands(parts[1]) if len(parts) > 1 else []
            if mnem == "ORG":
                flush()
                pc = _safe_eval(ops[0], symbols) & 0xFFFF
                continue
            if mnem == "DB":
                data = bytearray()
                for item in ops:
                    if (item.startswith('"') and item.endswith('"')) or (item.startswith("'") and item.endswith("'") and len(item) > 3):
                        data.extend(item[1:-1].encode("ascii"))
                    else:
                        v = 0 if (pass_num == 1 and not _try_eval(item, symbols)) else _safe_eval(item, symbols)
                        data.append(v & 0xFF)
                if cur_start is None:
                    cur_start = pc
                cur_buf.extend(data)
                pc += len(data)
                continue
            if mnem == "DW":
                data = bytearray()
                for item in ops:
                    v = 0 if (pass_num == 1 and not _try_eval(item, symbols)) else _safe_eval(item, symbols)
                    data.append(v & 0xFF)
                    data.append((v >> 8) & 0xFF)
                if cur_start is None:
                    cur_start = pc
                cur_buf.extend(data)
                pc += len(data)
                continue
            if mnem == "DS":
                count = _safe_eval(ops[0], symbols)
                fill = (_safe_eval(ops[1], symbols) & 0xFF) if len(ops) > 1 else 0x00
                data = bytes([fill]) * count
                if cur_start is None:
                    cur_start = pc
                cur_buf.extend(data)
                pc += count
                continue
            encoded = _encode_insn(mnem, ops, pc, symbols, pass_num, line_no)
            if cur_start is None:
                cur_start = pc
            cur_buf.extend(encoded)
            pc += len(encoded)
        flush()
    return segments, symbols
    
def _try_eval(expr: str, symbols: Dict[str, int]) -> bool:
    try:
        _safe_eval(expr, symbols)
        return True
    except Exception:
        return False


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: asm8051.py source.asm")
        raise SystemExit(1)
    segs, syms = assemble_file(sys.argv[1])
    for start, buf in segs:
        print(f"SEG 0x{start:04X} - 0x{start+len(buf)-1:04X} ({len(buf)} bytes)")
