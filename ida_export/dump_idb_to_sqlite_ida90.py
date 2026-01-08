from __future__ import annotations

import os
import sqlite3
import time
from typing import Any, List, Optional, Sequence, Tuple

import ida_funcs
import ida_ida
import ida_kernwin
import ida_name
import ida_nalt
import ida_segment
import ida_typeinf
import idautils
import idc


_U64_MASK = (1 << 64) - 1


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime())


def _ask_out_path() -> Optional[str]:
    env = os.environ.get("IDA_DUMP_SQLITE")
    if env:
        return os.path.abspath(env)
    p = ida_kernwin.ask_file(True, "*.sqlite", "Select output SQLite path")
    return os.path.abspath(p) if p else None


def _u64(x: int) -> int:
    return int(x) & _U64_MASK


def _hex64(x: int) -> str:
    return f"0x{_u64(x):016x}"


def _hex_or_none(x: Any) -> Optional[str]:
    if x is None:
        return None
    try:
        xi = int(x)
    except Exception:
        return None
    if xi < 0:
        return None
    return _hex64(xi)


def _hex_bytes(b: bytes) -> str:
    return b.hex()


def _safe_text(s: Any) -> str:
    if s is None:
        return ""
    if isinstance(s, str):
        return s.encode("utf-8", "replace").decode("utf-8", "replace")
    try:
        return str(s).encode("utf-8", "replace").decode("utf-8", "replace")
    except Exception:
        return ""


def _safe_input_file_path() -> str:
    try:
        return _safe_text(ida_nalt.get_input_file_path() or "")
    except UnicodeDecodeError:
        return ""
    except Exception:
        return ""


def _connect(db_path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("PRAGMA journal_mode=DELETE;")
    cur.execute("PRAGMA synchronous=OFF;")
    cur.execute("PRAGMA temp_store=MEMORY;")
    cur.execute("PRAGMA foreign_keys=ON;")
    cur.execute("PRAGMA cache_size=-524288;")
    con.commit()
    return con


def _schema(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta(
          k TEXT PRIMARY KEY,
          v TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS segments(
          start_ea_hex TEXT PRIMARY KEY,
          end_ea_hex TEXT NOT NULL,
          name TEXT,
          perm_hex TEXT,
          bitness_hex TEXT
        );

        CREATE TABLE IF NOT EXISTS names(
          ea_hex TEXT PRIMARY KEY,
          name TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS comments(
          ea_hex TEXT PRIMARY KEY,
          cmt TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS functions(
          start_ea_hex TEXT PRIMARY KEY,
          end_ea_hex TEXT NOT NULL,
          name TEXT NOT NULL,
          flags_hex TEXT NOT NULL,
          proto_1line TEXT,
          proto_def TEXT
        );

        CREATE TABLE IF NOT EXISTS imports(
          module_index_hex TEXT NOT NULL,
          module_name TEXT NOT NULL,
          ea_hex TEXT NOT NULL,
          name TEXT,
          ord_hex TEXT,
          PRIMARY KEY(module_index_hex, ea_hex)
        );

        CREATE TABLE IF NOT EXISTS exports(
          ordinal_hex TEXT NOT NULL,
          ea_hex TEXT NOT NULL,
          name TEXT,
          PRIMARY KEY(ordinal_hex, ea_hex)
        );

        CREATE TABLE IF NOT EXISTS strings(
          ea_hex TEXT PRIMARY KEY,
          strtype_hex TEXT,
          length_hex TEXT,
          value TEXT
        );

        CREATE TABLE IF NOT EXISTS local_types(
          ordinal_hex TEXT PRIMARY KEY,
          tid_hex TEXT,
          name TEXT,
          kind TEXT,
          size_hex TEXT,
          decl_1line TEXT,
          decl_def TEXT
        );

        CREATE TABLE IF NOT EXISTS udt_members(
          type_ordinal_hex TEXT NOT NULL,
          member_name TEXT NOT NULL,
          offset_bits_hex TEXT NOT NULL,
          size_bits_hex TEXT NOT NULL,
          member_type TEXT,
          member_cmt TEXT,
          member_flags_hex TEXT,
          PRIMARY KEY(type_ordinal_hex, member_name, offset_bits_hex)
        );

        CREATE TABLE IF NOT EXISTS enum_members(
          type_ordinal_hex TEXT NOT NULL,
          member_name TEXT NOT NULL,
          value_hex TEXT NOT NULL,
          PRIMARY KEY(type_ordinal_hex, member_name, value_hex)
        );

        -- Decompiler output (Hex-Rays) per function.
        CREATE TABLE IF NOT EXISTS decompilations(
          start_ea_hex TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          status TEXT NOT NULL,         -- ok | fail | skipped | no_hexrays
          error TEXT,                   -- error message if fail
          pseudocode TEXT               -- decompiled C-like text if ok
        );

        CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(name);
        CREATE INDEX IF NOT EXISTS idx_strings_value ON strings(value);
        CREATE INDEX IF NOT EXISTS idx_decomp_status ON decompilations(status);
        """
    )
    con.commit()


def _insert_many(cur: sqlite3.Cursor, table: str, columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
    if not rows:
        return
    ncol = len(columns)
    for i, r in enumerate(rows):
        if len(r) != ncol:
            raise RuntimeError(
                f"Insert width mismatch for {table}: row[{i}] has {len(r)} values, expected {ncol}. "
                f"Columns={columns}. Row={r}"
            )
    cols = ",".join(columns)
    ph = ",".join(["?"] * ncol)
    sql = f"INSERT OR REPLACE INTO {table}({cols}) VALUES({ph})"
    cur.executemany(sql, rows)


def _tinfo_decl_1line(tif: ida_typeinf.tinfo_t, name: str) -> str:
    try:
        return _safe_text(
            ida_typeinf.print_tinfo(
                "", 0, 0,
                ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_NOREGEX,
                tif, name, ""
            ) or ""
        )
    except Exception:
        return _safe_text(tif)


def _tinfo_decl_def(tif: ida_typeinf.tinfo_t, name: str) -> str:
    try:
        return _safe_text(
            ida_typeinf.print_tinfo(
                "", 0, 0,
                ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_NOREGEX,
                tif, name, ""
            ) or ""
        )
    except Exception:
        return _safe_text(tif)


def _export_meta(con: sqlite3.Connection) -> None:
    cur = con.cursor()

    md5_hex = ""
    try:
        md5_hex = _hex_bytes(ida_nalt.retrieve_input_file_md5())
    except Exception:
        pass

    crc32_hex = ""
    try:
        crc32_hex = _hex64(int(ida_nalt.retrieve_input_file_crc32()))
    except Exception:
        crc32_hex = ""

    fsize_hex = ""
    try:
        fsize_hex = _hex64(int(ida_nalt.retrieve_input_file_size()))
    except Exception:
        fsize_hex = ""

    kv = {
        "dump_time": _now_iso(),
        "root_filename": _safe_text(idc.get_root_filename() or ""),
        "input_file_path": _safe_input_file_path(),
        "input_file_md5": md5_hex,
        "input_file_crc32_hex": crc32_hex,
        "input_file_size_hex": fsize_hex,
        "procname": _safe_text(ida_ida.inf_get_procname() or ""),
        "is_64bit": "1" if ida_ida.inf_is_64bit() else "0",
        "min_ea_hex": _hex64(ida_ida.inf_get_min_ea()),
        "max_ea_hex": _hex64(ida_ida.inf_get_max_ea()),
    }

    rows = [(k, _safe_text(v)) for k, v in kv.items()]
    _insert_many(con.cursor(), "meta", ["k", "v"], rows)
    con.commit()


def _export_segments(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    rows: List[Tuple[Any, ...]] = []
    for s_ea in idautils.Segments():
        seg = ida_segment.getseg(s_ea)
        if not seg:
            continue
        s = int(seg.start_ea)
        e = int(seg.end_ea)
        rows.append((
            _hex64(s),
            _hex64(e),
            _safe_text(ida_segment.get_segm_name(seg) or ""),
            _hex_or_none(int(seg.perm)),
            _hex_or_none(int(seg.bitness)),
        ))
    _insert_many(cur, "segments", ["start_ea_hex", "end_ea_hex", "name", "perm_hex", "bitness_hex"], rows)
    con.commit()


def _export_names(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []
    for ea, name in idautils.Names():
        ea = int(ea)
        buf.append((_hex64(ea), _safe_text(name)))
        if len(buf) >= 50000:
            _insert_many(cur, "names", ["ea_hex", "name"], buf)
            con.commit()
            buf.clear()
    if buf:
        _insert_many(cur, "names", ["ea_hex", "name"], buf)
        con.commit()


def _export_comments(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []
    for ea, _nm in idautils.Names():
        ea = int(ea)
        c0 = idc.get_cmt(ea, 0) or ""
        c1 = idc.get_cmt(ea, 1) or ""
        c = (c0 + ("\n" if c0 and c1 else "") + c1).strip()
        if c:
            buf.append((_hex64(ea), _safe_text(c)))
        if len(buf) >= 50000:
            _insert_many(cur, "comments", ["ea_hex", "cmt"], buf)
            con.commit()
            buf.clear()
    if buf:
        _insert_many(cur, "comments", ["ea_hex", "cmt"], buf)
        con.commit()


def _export_imports(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []

    qty = ida_nalt.get_import_module_qty()
    for i in range(qty):
        modname = _safe_text(ida_nalt.get_import_module_name(i) or "")
        imod_hex = _hex64(int(i))

        def _cb(ea, name, ord_):
            ea = int(ea)
            ord_hex = None
            try:
                if ord_ is not None:
                    ord_hex = _hex64(int(ord_))
            except Exception:
                ord_hex = None

            buf.append((
                imod_hex,
                modname,
                _hex64(ea),
                _safe_text(name) if name else None,
                ord_hex,
            ))
            return True

        try:
            ida_nalt.enum_import_names(i, _cb)
        except Exception:
            continue

        if len(buf) >= 50000:
            _insert_many(cur, "imports", ["module_index_hex", "module_name", "ea_hex", "name", "ord_hex"], buf)
            con.commit()
            buf.clear()

    if buf:
        _insert_many(cur, "imports", ["module_index_hex", "module_name", "ea_hex", "name", "ord_hex"], buf)
        con.commit()


def _export_exports(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []
    for _idx, ordinal, ea, name in idautils.Entries():
        ea = int(ea)
        buf.append((_hex64(int(ordinal)), _hex64(ea), _safe_text(name) if name else None))
        if len(buf) >= 50000:
            _insert_many(cur, "exports", ["ordinal_hex", "ea_hex", "name"], buf)
            con.commit()
            buf.clear()
    if buf:
        _insert_many(cur, "exports", ["ordinal_hex", "ea_hex", "name"], buf)
        con.commit()


def _export_functions(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []

    for f_ea in idautils.Functions():
        fn = ida_funcs.get_func(f_ea)
        if not fn:
            continue
        s = int(fn.start_ea)
        e = int(fn.end_ea)
        name = ida_name.get_ea_name(f_ea) or idc.get_func_name(f_ea) or f"sub_{f_ea:x}"
        flags = int(fn.flags)

        proto_1line = ""
        proto_def = ""
        try:
            tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(tif, f_ea):
                proto_1line = _tinfo_decl_1line(tif, name)
                proto_def = _tinfo_decl_def(tif, name)
        except Exception:
            pass

        buf.append((_hex64(s), _hex64(e), _safe_text(name), _hex64(flags), proto_1line, proto_def))

        if len(buf) >= 20000:
            _insert_many(cur, "functions", ["start_ea_hex", "end_ea_hex", "name", "flags_hex", "proto_1line", "proto_def"], buf)
            con.commit()
            buf.clear()

    if buf:
        _insert_many(cur, "functions", ["start_ea_hex", "end_ea_hex", "name", "flags_hex", "proto_1line", "proto_def"], buf)
        con.commit()


def _export_strings(con: sqlite3.Connection) -> None:
    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []
    try:
        import idaapi
        idaapi.auto_wait()
    except Exception:
        pass

    for st in idautils.Strings():
        try:
            ea = int(st.ea)
            buf.append((_hex64(ea), _hex_or_none(int(st.strtype)), _hex_or_none(int(st.length)), _safe_text(str(st))))
        except Exception:
            continue

        if len(buf) >= 20000:
            _insert_many(cur, "strings", ["ea_hex", "strtype_hex", "length_hex", "value"], buf)
            con.commit()
            buf.clear()

    if buf:
        _insert_many(cur, "strings", ["ea_hex", "strtype_hex", "length_hex", "value"], buf)
        con.commit()


def _export_local_types(con: sqlite3.Connection) -> None:
    cur = con.cursor()

    type_rows: List[Tuple[Any, ...]] = []
    udt_rows: List[Tuple[Any, ...]] = []
    enum_rows: List[Tuple[Any, ...]] = []

    limit = int(ida_typeinf.get_ordinal_limit())

    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        try:
            ok = bool(tif.get_numbered_type(None, ordinal))
        except Exception:
            ok = False
        if not ok:
            continue

        tname = ""
        try:
            tname = tif.get_type_name() or ""
        except Exception:
            tname = ""

        tid = None
        try:
            tid = int(tif.get_tid())
        except Exception:
            tid = None

        size = None
        try:
            sz = int(tif.get_size())
            size = sz if sz >= 0 else None
        except Exception:
            size = None

        kind = "other"
        try:
            if tif.is_udt():
                kind = "union" if tif.is_union() else "struct"
            elif tif.is_enum():
                kind = "enum"
            elif tif.is_typeref():
                kind = "typedef"
        except Exception:
            pass

        decl_1line = _tinfo_decl_1line(tif, tname)
        decl_def = _tinfo_decl_def(tif, tname)

        ord_hex = _hex64(int(ordinal))
        type_rows.append((ord_hex, _hex_or_none(tid), _safe_text(tname), kind, _hex_or_none(size), decl_1line, decl_def))

        try:
            if kind in ("struct", "union"):
                for udm in tif.iter_udt():
                    off_bits = int(getattr(udm, "offset", 0))
                    size_bits = int(getattr(udm, "size", 0))
                    mem_name = _safe_text(getattr(udm, "name", "") or "")
                    mem_type = getattr(udm, "type", None)
                    mem_cmt = getattr(udm, "cmt", None)
                    mem_flags = int(getattr(udm, "flags", 0))
                    udt_rows.append((
                        ord_hex,
                        mem_name,
                        _hex64(off_bits),
                        _hex64(size_bits),
                        _safe_text(str(mem_type)) if mem_type is not None else None,
                        _safe_text(mem_cmt) if mem_cmt else None,
                        _hex64(mem_flags),
                    ))
            elif kind == "enum":
                for edm in tif.iter_enum():
                    mem_name = _safe_text(getattr(edm, "name", "") or "")
                    v = int(getattr(edm, "value", 0))
                    enum_rows.append((ord_hex, mem_name, _hex64(v)))
        except Exception:
            pass

        if len(type_rows) >= 20000:
            _insert_many(cur, "local_types", ["ordinal_hex", "tid_hex", "name", "kind", "size_hex", "decl_1line", "decl_def"], type_rows)
            _insert_many(cur, "udt_members",
                         ["type_ordinal_hex", "member_name", "offset_bits_hex", "size_bits_hex", "member_type", "member_cmt", "member_flags_hex"],
                         udt_rows)
            _insert_many(cur, "enum_members", ["type_ordinal_hex", "member_name", "value_hex"], enum_rows)
            con.commit()
            type_rows.clear()
            udt_rows.clear()
            enum_rows.clear()

    if type_rows:
        _insert_many(cur, "local_types", ["ordinal_hex", "tid_hex", "name", "kind", "size_hex", "decl_1line", "decl_def"], type_rows)
    if udt_rows:
        _insert_many(cur, "udt_members",
                     ["type_ordinal_hex", "member_name", "offset_bits_hex", "size_bits_hex", "member_type", "member_cmt", "member_flags_hex"],
                     udt_rows)
    if enum_rows:
        _insert_many(cur, "enum_members", ["type_ordinal_hex", "member_name", "value_hex"], enum_rows)
    con.commit()


def _export_decompilations(con: sqlite3.Connection) -> None:
    want = os.environ.get("IDA_DUMP_DECOMP", "1").strip()
    if want in ("0", "false", "False", "no", "NO"):
        return

    try:
        import ida_hexrays
        import ida_lines
    except Exception as e:
        # No decompiler module at all
        _insert_many(
            con.cursor(),
            "meta",
            ["k", "v"],
            [("hexrays_available", "0"), ("hexrays_error", _safe_text(e))],
        )
        con.commit()
        return

    # Must be called before using other decompiler APIs.
    ok = False
    try:
        ok = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        ok = False

    _insert_many(
        con.cursor(),
        "meta",
        ["k", "v"],
        [("hexrays_available", "1" if ok else "0")],
    )
    con.commit()

    if not ok:
        return

    # Ensure auto-analysis is done before decompiling many functions.
    try:
        import idaapi
        idaapi.auto_wait()
    except Exception:
        pass

    cur = con.cursor()
    buf: List[Tuple[Any, ...]] = []

    for f_ea in idautils.Functions():
        fn = ida_funcs.get_func(f_ea)
        if not fn:
            continue
        s = int(fn.start_ea)
        name = ida_name.get_ea_name(f_ea) or idc.get_func_name(f_ea) or f"sub_{f_ea:x}"
        s_hex = _hex64(s)

        status = "ok"
        err = None
        pseudo = None

        try:
            cfunc = ida_hexrays.decompile(s)
            if cfunc is None:
                status = "fail"
                err = "decompile() returned None"
            else:
                pc = cfunc.get_pseudocode()
                lines = []
                for sl in pc:
                    try:
                        lines.append(ida_lines.tag_remove(sl.line))
                    except Exception:
                        lines.append(_safe_text(getattr(sl, "line", "")))
                pseudo = "\n".join(lines)
        except Exception as e:
            status = "fail"
            err = _safe_text(e)

        buf.append((s_hex, _safe_text(name), status, err, pseudo))

        if len(buf) >= 2000:
            _insert_many(cur, "decompilations", ["start_ea_hex", "name", "status", "error", "pseudocode"], buf)
            con.commit()
            buf.clear()

    if buf:
        _insert_many(cur, "decompilations", ["start_ea_hex", "name", "status", "error", "pseudocode"], buf)
        con.commit()


def _post_finalize_single_file(con: sqlite3.Connection) -> None:
    try:
        con.commit()
    except Exception:
        pass


def main() -> None:
    out_path = _ask_out_path()
    if not out_path:
        ida_kernwin.msg("[dump] cancelled.\n")
        return

    if os.path.exists(out_path):
        try:
            os.remove(out_path)
        except Exception as e:
            ida_kernwin.warning(f"Cannot overwrite existing file:\n{out_path}\n{e}")
            return

    ida_kernwin.show_wait_box("HIDECANCEL\nDumping IDB to SQLite (ALL-HEX numerics, includes decompiler output if available)...\n(ESC to cancel)")
    try:
        con = _connect(out_path)
        _schema(con)

        _export_meta(con)
        _export_segments(con)
        _export_names(con)
        _export_comments(con)
        _export_imports(con)
        _export_exports(con)
        _export_functions(con)
        _export_strings(con)
        _export_local_types(con)
        _export_decompilations(con)

        _post_finalize_single_file(con)
        con.close()
    finally:
        ida_kernwin.hide_wait_box()

    ida_kernwin.info(f"SQLite dump completed:\n{out_path}")


if __name__ == "__main__":
    main()
