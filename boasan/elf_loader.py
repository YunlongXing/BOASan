from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .ir import BinaryInfo, RelocInfo, SectionInfo, SymbolInfo


INTERESTING_IMPORTS = {
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "memcpy_chk",
    "__memcpy_chk",
    "operator new",
    "operator delete",
}


def _strip_symbol_version(name: str) -> str:
    return name.split("@", 1)[0]


def canonical_import_name(name: str | None) -> str | None:
    """Normalize allocator/libc/C++ allocation imports BOASan cares about."""
    if not name:
        return None
    raw = _strip_symbol_version(name)
    if raw == "__memcpy_chk":
        return "memcpy_chk"
    if raw in INTERESTING_IMPORTS:
        return raw
    if raw.startswith(("_Zn", "_Znw", "_Zna")):
        return "operator new"
    if raw.startswith(("_Zdl", "_Zda")):
        return "operator delete"
    return None


def _is_relocation_section(section: object) -> bool:
    section_type = str(section.header["sh_type"])
    return section_type in {"SHT_REL", "SHT_RELA"}


def _section_data(section: object) -> bytes:
    if int(section.header["sh_size"]) == 0:
        return b""
    if str(section.header["sh_type"]) == "SHT_NOBITS":
        return b""
    try:
        return section.data()
    except Exception:
        return b""


def _section_name_by_index(elf: object, index: object) -> str | None:
    if not isinstance(index, int):
        return None
    section = elf.get_section(index)
    return section.name if section is not None else None


def _symbol_section_name(elf: object, symbol: object) -> str | None:
    section_index = symbol.entry["st_shndx"]
    if section_index == "SHN_UNDEF":
        return None
    return _section_name_by_index(elf, section_index)


def _read_sections(elf: object) -> tuple[list[SectionInfo], SectionInfo | None]:
    sections: list[SectionInfo] = []
    text_section: SectionInfo | None = None
    first_executable: SectionInfo | None = None
    for section in elf.iter_sections():
        info = SectionInfo(
            name=section.name,
            address=int(section.header["sh_addr"]),
            offset=int(section.header["sh_offset"]),
            size=int(section.header["sh_size"]),
            flags=int(section.header["sh_flags"]),
            section_type=str(section.header["sh_type"]),
            data=_section_data(section),
        )
        sections.append(info)
        if info.name == ".text":
            text_section = info
        if first_executable is None and info.executable and info.data:
            first_executable = info
    return sections, text_section or first_executable


def _read_symbols(elf: object) -> list[SymbolInfo]:
    symbols: list[SymbolInfo] = []
    seen: set[tuple[str, int, int, str, str, str | None, bool]] = set()
    for symtab_name in (".symtab", ".dynsym"):
        symtab = elf.get_section_by_name(symtab_name)
        if symtab is None:
            continue
        for sym in symtab.iter_symbols():
            raw_name = sym.name
            if not raw_name:
                continue
            name = _strip_symbol_version(raw_name)
            address = int(sym.entry["st_value"])
            size = int(sym.entry["st_size"])
            kind = str(sym.entry["st_info"]["type"])
            bind = str(sym.entry["st_info"]["bind"])
            is_import = sym.entry["st_shndx"] == "SHN_UNDEF"
            section_name = _symbol_section_name(elf, sym)
            key = (name, address, size, kind, bind, section_name, is_import)
            if key in seen:
                continue
            seen.add(key)
            symbols.append(
                SymbolInfo(
                    name=name,
                    address=address,
                    size=size,
                    kind=kind,
                    bind=bind,
                    section=section_name,
                    is_import=is_import,
                    raw_name=raw_name,
                )
            )
    symbols.sort(key=lambda sym: (sym.address, sym.name, sym.is_import))
    return symbols


def _reloc_kind(section_name: str, target_section: str | None, symbol_name: str | None) -> tuple[bool, bool]:
    lower_names = " ".join(part for part in (section_name, target_section or "")).lower()
    is_plt = ".plt" in lower_names
    is_got = ".got" in lower_names or ".rela.plt" in section_name or ".rel.plt" in section_name
    if symbol_name and canonical_import_name(symbol_name):
        is_got = is_got or ".rela.dyn" in section_name or ".rel.dyn" in section_name
    return is_plt, is_got


def _read_relocations(elf: object) -> tuple[list[RelocInfo], set[str], set[str], set[str]]:
    relocations: list[RelocInfo] = []
    imported: set[str] = set()
    plt_symbols: set[str] = set()
    got_symbols: set[str] = set()

    for relocation_section in elf.iter_sections():
        if not _is_relocation_section(relocation_section):
            continue

        linked_section = elf.get_section(relocation_section.header["sh_link"])
        target_section = elf.get_section(relocation_section.header["sh_info"])
        target_section_name = target_section.name if target_section is not None else None

        for relocation in relocation_section.iter_relocations():
            symbol_name = None
            if linked_section is not None:
                symbol_index = relocation.entry["r_info_sym"]
                if symbol_index:
                    symbol = linked_section.get_symbol(symbol_index)
                    symbol_name = _strip_symbol_version(symbol.name) if symbol.name else None

            is_plt, is_got = _reloc_kind(relocation_section.name, target_section_name, symbol_name)
            if symbol_name:
                canonical = canonical_import_name(symbol_name)
                if canonical:
                    imported.add(canonical)
                if is_plt:
                    plt_symbols.add(symbol_name)
                if is_got:
                    got_symbols.add(symbol_name)

            addend = None
            if "r_addend" in relocation.entry:
                addend = int(relocation.entry["r_addend"])
            relocations.append(
                RelocInfo(
                    section=relocation_section.name,
                    offset=int(relocation.entry["r_offset"]),
                    reloc_type=str(relocation.entry["r_info_type"]),
                    symbol_name=symbol_name,
                    addend=addend,
                    target_section=target_section_name,
                    is_plt=is_plt,
                    is_got=is_got,
                )
            )

    relocations.sort(key=lambda reloc: (reloc.offset, reloc.section, reloc.symbol_name or ""))
    return relocations, imported, plt_symbols, got_symbols


def _mark_plt_got_symbols(
    symbols: Iterable[SymbolInfo],
    plt_symbols: set[str],
    got_symbols: set[str],
) -> None:
    for symbol in symbols:
        raw = symbol.raw_name or symbol.name
        stripped = _strip_symbol_version(raw)
        if stripped in plt_symbols or symbol.name in plt_symbols:
            symbol.is_plt = True
        if stripped in got_symbols or symbol.name in got_symbols:
            symbol.is_got = True


def _imported_from_symbols(symbols: Iterable[SymbolInfo]) -> set[str]:
    imported: set[str] = set()
    for symbol in symbols:
        if not symbol.is_import:
            continue
        canonical = canonical_import_name(symbol.raw_name or symbol.name)
        if canonical:
            imported.add(canonical)
    return imported


def load_binary_info(path: str | Path) -> BinaryInfo:
    """Read an x86-64 ELF and return BOASan's Phase 1 metadata."""
    try:
        from elftools.common.exceptions import ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError as exc:
        raise RuntimeError("pyelftools is required: pip install pyelftools") from exc

    binary_path = Path(path)
    with binary_path.open("rb") as fp:
        magic = fp.read(4)
        fp.seek(0)
        if magic != b"\x7fELF":
            raise ValueError(f"{binary_path} is not an ELF binary")
        try:
            elf = ELFFile(fp)
        except ELFError as exc:
            raise ValueError(f"{binary_path} is not a valid ELF binary") from exc

        arch = elf.get_machine_arch()
        is_x86_64 = arch == "x64"
        if not is_x86_64:
            raise ValueError(f"BOASan MVP supports x86-64 ELF only, got {arch!r}")

        sections, text_section = _read_sections(elf)
        symbols = _read_symbols(elf)
        relocations, reloc_imports, plt_symbols, got_symbols = _read_relocations(elf)
        _mark_plt_got_symbols(symbols, plt_symbols, got_symbols)

        imported_functions = _imported_from_symbols(symbols) | reloc_imports
        elf_type = str(elf.header["e_type"])
        is_pie = elf_type == "ET_DYN"

        return BinaryInfo(
            path=str(binary_path),
            arch=arch,
            entry=int(elf.header["e_entry"]),
            text_base=text_section.address if text_section is not None else 0,
            text_bytes=text_section.data if text_section is not None else b"",
            sections=sections,
            symbols=symbols,
            relocations=relocations,
            imported_functions=imported_functions,
            is_elf=True,
            is_x86_64=is_x86_64,
            is_pie=is_pie,
            is_pic=is_pie,
        )


def load_elf(path: str | Path) -> BinaryInfo:
    """Backward-compatible alias for the BOASan analysis pipeline."""
    return load_binary_info(path)

