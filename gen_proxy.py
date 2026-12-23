import os
import struct
from collections import defaultdict


def rva_to_offset(rva, sections):
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    raise ValueError(f"RVA 0x{rva:x} out of range")


def read_cstr(data, offset):
    end = data.index(b"\x00", offset)
    return data[offset:end].decode("ascii")


def parse_exports(dll_path):
    with open(dll_path, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        raise RuntimeError("Invalid DOS header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError("Invalid PE header")

    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise RuntimeError(f"Expected x64 PE32+, got 0x{magic:x}")

    export_rva, _ = struct.unpack_from("<II", data, opt_off + 112)
    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))

    exp_off = rva_to_offset(export_rva, sections)
    base_ord, num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from(
        "<IIIIII", data, exp_off + 16
    )

    funcs_off = rva_to_offset(funcs_rva, sections)
    names_off = rva_to_offset(names_rva, sections)
    ords_off = rva_to_offset(ords_rva, sections)

    idx_to_names = defaultdict(list)
    for i in range(num_names):
        name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
        func_idx = struct.unpack_from("<H", data, ords_off + i * 2)[0]
        idx_to_names[func_idx].append(read_cstr(data, rva_to_offset(name_rva, sections)))

    used_ordinals = set()
    entries = []
    for func_idx in range(num_funcs):
        func_rva = struct.unpack_from("<I", data, funcs_off + func_idx * 4)[0]
        if func_rva == 0:
            continue
        ordinal = base_ord + func_idx
        names = idx_to_names.get(func_idx, [])
        if not names:
            entries.append((ordinal, None))
            used_ordinals.add(ordinal)
        else:
            for name in names:
                if ordinal not in used_ordinals:
                    entries.append((ordinal, name))
                    used_ordinals.add(ordinal)
                else:
                    entries.append((None, name))

    return entries


def main():
    win_dir = os.environ.get("SystemRoot", r"C:\Windows")
    dll_path = os.path.join(win_dir, "System32", "winmm.dll")
    entries = parse_exports(dll_path)
    if len(entries) < 50:
        raise RuntimeError(f"Too few exports parsed ({len(entries)}) from {dll_path}")

    def_lines = ["LIBRARY winmm", "EXPORTS"]
    inc_lines = [
        "#pragma once",
        f"static constexpr size_t PROXY_EXPORT_COUNT = {len(entries)};",
        "static const char* const kProxyExportNames[PROXY_EXPORT_COUNT] = {",
    ]
    asm_lines = [
        ".data",
        "EXTERN g_orig : QWORD",
        "",
        ".code",
        "EXTERN EnsureRealWinmmLoaded : PROC",
        "",
        "ResolveAndJump PROC",
        "    push rax",
        "    push rcx",
        "    push rdx",
        "    push r8",
        "    push r9",
        "    sub rsp, 20h",
        "    call EnsureRealWinmmLoaded",
        "    add rsp, 20h",
        "    pop r9",
        "    pop r8",
        "    pop rdx",
        "    pop rcx",
        "    pop rax",
        "    lea r10, g_orig",
        "    mov rax, QWORD PTR [r10 + rax*8]",
        "    test rax, rax",
        "    jz resolve_fail",
        "    jmp rax",
        "resolve_fail:",
        "    xor eax, eax",
        "    ret",
        "ResolveAndJump ENDP",
        "",
    ]

    for idx, (ordinal, name) in enumerate(entries):
        sym = f"PROXY_{idx}"
        if name is None:
            def_lines.append(f"    {sym} @{ordinal} NONAME")
            inc_lines.append(f"    MAKEINTRESOURCEA({ordinal}),")
        elif ordinal is not None:
            def_lines.append(f"    {name}={sym} @{ordinal}")
            inc_lines.append(f'    "{name}",')
        else:
            def_lines.append(f"    {name}={sym}")
            inc_lines.append(f'    "{name}",')

        asm_lines.extend([
            f"{sym} PROC",
            "    lea r10, g_orig",
            f"    mov rax, QWORD PTR [r10 + {idx * 8}]",
            "    test rax, rax",
            "    jz @f",
            "    jmp rax",
            "@@:",
            f"    mov eax, {idx}",
            "    jmp ResolveAndJump",
            f"{sym} ENDP",
            "",
        ])

    inc_lines.append("};")
    asm_lines.append("END")

    with open("winmm.def", "w", encoding="ascii", newline="\r\n") as f:
        f.write("\n".join(def_lines) + "\n")
    with open("proxy_exports.inc", "w", encoding="ascii", newline="\r\n") as f:
        f.write("\n".join(inc_lines) + "\n")
    with open("proxy.asm", "w", encoding="ascii", newline="\r\n") as f:
        f.write("\n".join(asm_lines) + "\n")

    print(f"Generated winmm proxy for {len(entries)} exports from {dll_path}")


if __name__ == "__main__":
    main()
