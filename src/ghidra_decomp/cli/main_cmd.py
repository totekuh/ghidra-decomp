"""CLI entry point for ghidra-decomp."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import click

_quiet = False


def _echo(*args, **kwargs) -> None:
    """click.echo wrapper that suppresses output in --json mode."""
    if not _quiet:
        click.echo(*args, **kwargs)


def _validate_regex(
    ctx: click.Context, param: click.Parameter, value: tuple[str, ...]
) -> tuple[str, ...]:
    for pattern in value:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise click.BadParameter(f"invalid regex {pattern!r}: {exc}") from exc
    return value


from .. import __version__
from ..decompiler import (
    decompile_binary,
    list_languages,
)


def _validate_hex_address(
    ctx: click.Context,
    param: click.Parameter,
    value: str | None,
) -> str | None:
    """Validate that *value* is a parseable hex address string."""
    if value is None:
        return None
    cleaned = value.removeprefix("0x").removeprefix("0X")
    if not cleaned:
        raise click.BadParameter(f"not a valid hex address: {value!r}")
    try:
        int(cleaned, 16)
    except ValueError:
        raise click.BadParameter(f"not a valid hex address: {value!r}") from None
    return value


def _validate_hex_address_multi(
    ctx: click.Context,
    param: click.Parameter,
    value: tuple[str, ...],
) -> tuple[str, ...]:
    """Validate each element in a ``multiple=True`` hex-address option."""
    for v in value:
        cleaned = v.removeprefix("0x").removeprefix("0X")
        if not cleaned:
            raise click.BadParameter(f"not a valid hex address: {v!r}")
        try:
            int(cleaned, 16)
        except ValueError:
            raise click.BadParameter(f"not a valid hex address: {v!r}") from None
    return value


def _build_json_summary(binary: Path, output: Path) -> dict:
    """Build a machine-readable summary from the written manifest."""
    manifest_path = output / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    counts = manifest.get("counts", {})
    return {
        "binary": str(binary),
        "output": str(output),
        "version": __version__,
        "functions_total": counts.get("discovered", 0),
        "functions_successful": counts.get("successful", 0),
        "functions_fallback": counts.get("fallback", 0),
        "functions_failed": counts.get("failed", 0),
        "functions_external": counts.get("external", 0),
        "functions_reused": counts.get("skipped", 0),
        "manifest": str(manifest_path),
    }


def _exit_code(counts: dict, *, strict: bool) -> int:
    """Map a finished run's function counts to the process exit code."""
    successful = counts.get("successful", 0)
    failed = counts.get("failed", 0)
    attempted = successful + counts.get("fallback", 0) + failed
    if attempted and not successful:
        return 2
    if strict and failed:
        return 2
    return 0


# ── Export command (the main command) ────────────────────────────────


@click.command()
@click.version_option(version=__version__, prog_name="ghidra-decomp")
@click.argument(
    "binary",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    required=False,
)
@click.option(
    "-o",
    "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Output directory. Defaults to <binary_name>_decomp/",
)
@click.option(
    "--timeout",
    type=click.IntRange(min=1),
    default=60,
    show_default=True,
    help="Decompilation timeout per function (seconds).",
)
@click.option(
    "--combined",
    is_flag=True,
    default=False,
    help="Also emit all_functions.c containing every function.",
)
@click.option(
    "--listing-comments",
    "listing_comments",
    is_flag=True,
    default=False,
    help="Include plate, pre, post and end-of-line listing comments per function. "
    "Carries DWARF annotations, analyzer findings and user comments. Off by default.",
)
@click.option(
    "--pcode",
    is_flag=True,
    default=False,
    help="Also emit a <function>.pcode.json per function: SSA high-pcode ops, "
    "def-use, the block CFG, varnode storage, resolved call arguments with "
    "caller-site types, and return types. Large output; off by default.",
)
@click.option(
    "--alloc-map",
    "alloc_map",
    is_flag=True,
    default=False,
    help="Emit alloc_map.json recording every allocation call site, where the "
    "result pointer is stored, and how it is forwarded. Implies --pcode.",
)
@click.option(
    "--struct-map",
    "struct_map",
    is_flag=True,
    default=False,
    help="Emit struct_map.json recording every resolved struct/union type "
    "referenced by decompiled functions. Implies --alloc-map and --pcode.",
)
@click.option(
    "--alloc-map-config",
    "alloc_map_config",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="JSON file extending the built-in allocator list for --alloc-map.",
)
@click.option(
    "--ghidra-path",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    envvar="GHIDRA_INSTALL_DIR",
    default=None,
    help="Path to Ghidra installation. Falls back to GHIDRA_INSTALL_DIR env var.",
)
@click.option(
    "--base-addr",
    type=str,
    default=None,
    callback=_validate_hex_address,
    help="Rebase the binary to this address before analysis (e.g. 0x80000000).",
)
@click.option(
    "--entry",
    type=str,
    default=None,
    callback=_validate_hex_address,
    help="Mark this address as the program entry point and disassemble from it "
    "before analysis (e.g. 0x31000). Useful for raw binaries.",
)
@click.option(
    "--language",
    type=str,
    default=None,
    help="Force Ghidra language/processor ID (e.g. ARM:LE:32:v7). "
    "Use when auto-detect fails. See --list-languages.",
)
@click.option(
    "--compiler",
    type=str,
    default=None,
    help="Force compiler spec ID (e.g. gcc, default, windows). "
    "Requires --language. See --list-languages.",
)
@click.option(
    "--list-languages",
    "list_langs",
    is_flag=True,
    default=False,
    help="List all available Ghidra language IDs and their compiler specs, then exit.",
)
@click.option(
    "--resume",
    is_flag=True,
    default=False,
    help="Reuse per-function artifacts from an existing output whose hashes "
    "still match, re-running only missing, failed, and fallback functions.",
)
@click.option(
    "--workers",
    type=click.IntRange(min=1),
    default=None,
    help="Number of decompiler threads. Defaults to min(4, CPU count); JVM "
    "memory, not CPU count, is usually the limit.",
)
@click.option(
    "--include",
    multiple=True,
    callback=_validate_regex,
    help="Export only functions whose name matches this regular expression. "
    "Repeatable; a function matching any pattern is kept.",
)
@click.option(
    "--exclude",
    multiple=True,
    callback=_validate_regex,
    help="Skip functions whose name matches this regular expression. "
    "Repeatable; applied after --include.",
)
@click.option(
    "--gdt",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Apply a Ghidra data type archive (.gdt) before analysis. Repeatable; "
    "changes the analysis fingerprint.",
)
@click.option(
    "--pdb",
    type=str,
    default=None,
    help="PDB symbol source: 'auto' (fetch from symbol server), "
    "'none' (suppress detection), or a local file path. "
    "Default: detect and prompt interactively.",
)
@click.option(
    "--gzf",
    is_flag=True,
    default=False,
    help="Also export program.gzf so the analyzed program can be reopened in "
    "the Ghidra GUI.",
)
@click.option(
    "--semgrep-config",
    "semgrep_config",
    default=None,
    help="Scan the exported pseudocode with semgrep after the corpus is built "
    "and write semgrep.sarif (e.g. 'auto' or a rules path).",
)
@click.option(
    "--function",
    multiple=True,
    callback=_validate_hex_address_multi,
    help="Export the function at this entry address regardless of name "
    "filters (e.g. 00101234). Repeatable.",
)
@click.option(
    "--verbose-analysis",
    is_flag=True,
    default=False,
    help="Attach a console monitor to auto-analysis so progress is printed.",
)
@click.option(
    "--mermaid",
    is_flag=True,
    default=False,
    help="Render the call graph as Mermaid flowcharts in callgraphs/.",
)
@click.option(
    "--cpp-export",
    is_flag=True,
    default=False,
    help="Export a single C source file and header via Ghidra's CppExporter.",
)
@click.option(
    "--max-ram-percent",
    type=click.FloatRange(min=1.0, max=100.0),
    default=50.0,
    show_default=True,
    help="JVM MaxRAMPercentage for heap sizing (1.0-100.0).",
)
@click.option(
    "--print-jvm-flags",
    is_flag=True,
    default=False,
    help="Print JVM flag values at startup (-XX:+PrintFlagsFinal).",
)
@click.option(
    "--callgraph-depth",
    type=click.IntRange(min=1, max=10),
    default=1,
    show_default=True,
    help="Neighborhood hops for per-function Mermaid callgraphs.",
)
@click.option(
    "--condense-threshold",
    type=click.IntRange(min=1),
    default=None,
    help="Collapse Mermaid whole-graph when edges exceed this count.",
)
@click.option(
    "--reachable",
    nargs=2,
    type=str,
    default=None,
    metavar="FROM TO",
    help="Check if FROM can reach TO in the call graph.",
)
@click.option(
    "--no-polish",
    "no_polish",
    is_flag=True,
    default=False,
    help="Skip post-processing that cleans up decompiled pseudocode.",
)
@click.option(
    "--aggressive",
    "aggressive",
    is_flag=True,
    default=False,
    help="Enable off-by-default analyzers (Decompiler Parameter ID) for better "
    "parameter and return-type recovery. Slower.",
)
@click.option(
    "--max-payload-mb",
    "max_payload_mb",
    type=click.IntRange(min=1),
    default=None,
    help="Raise Ghidra's per-function decompiler payload cap (MB). Rescues very "
    "large functions that otherwise fail to decompile. Default: Ghidra's "
    "built-in limit (~50MB).",
)
@click.option(
    "--build-kernel-gdt",
    "kernel_src",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Build a .gdt type archive from a Linux kernel source tree. "
    "Requires --arch and -o.",
)
@click.option(
    "--arch",
    default=None,
    help="Target architecture for --build-kernel-gdt "
    "(x86_64, x86, arm, arm64, mips, riscv64, ppc).",
)
@click.option(
    "--kernel-config",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Kernel .config or autoconf.h for --build-kernel-gdt.",
)
@click.option(
    "--no-tree-headers",
    is_flag=True,
    default=False,
    help="Only use curated priority headers for --build-kernel-gdt "
    "(skip full tree scan).",
)
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Exit 2 if any function failed to decompile. By default a run exits 2 "
    "only when no function could be decompiled.",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    default=False,
    help="Print a machine-readable JSON summary to stdout instead of human text.",
)
def main(
    binary: Path | None,
    output: Path | None,
    timeout: int,
    combined: bool,
    listing_comments: bool,
    pcode: bool,
    alloc_map: bool,
    struct_map: bool,
    alloc_map_config: Path | None,
    ghidra_path: Path | None,
    base_addr: str | None,
    entry: str | None,
    language: str | None,
    compiler: str | None,
    list_langs: bool,
    resume: bool,
    workers: int | None,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    function: tuple[str, ...],
    gdt: tuple[Path, ...],
    pdb: str | None,
    gzf: bool,
    semgrep_config: str | None,
    verbose_analysis: bool,
    mermaid: bool,
    cpp_export: bool,
    max_ram_percent: float,
    print_jvm_flags: bool,
    callgraph_depth: int,
    condense_threshold: int | None,
    reachable: tuple[str, str] | None,
    no_polish: bool,
    aggressive: bool,
    max_payload_mb: int | None,
    kernel_src: Path | None,
    arch: str | None,
    kernel_config: Path | None,
    no_tree_headers: bool,
    strict: bool,
    json_output: bool,
) -> None:
    """Decompile BINARY into a browsable source tree.

    Produces one .c file per function, plus JSON indexes for strings,
    call graph, imports, and exports.
    """
    global _quiet
    _quiet = json_output
    try:
        if list_langs:
            list_languages(ghidra_path=ghidra_path)
            return

        if kernel_src is not None:
            if output is None:
                raise click.UsageError("--build-kernel-gdt requires -o.")
            if arch is None:
                raise click.UsageError("--build-kernel-gdt requires --arch.")
            from ghidra_decomp.kernel_gdt import KernelGdtError, build_kernel_gdt

            try:
                stats = build_kernel_gdt(
                    kernel_src.resolve(),
                    arch,
                    output.resolve(),
                    config=kernel_config,
                    ghidra_path=ghidra_path,
                    max_ram_percent=max_ram_percent,
                    scan_tree=not no_tree_headers,
                )
            except KernelGdtError as exc:
                raise click.ClickException(str(exc)) from exc
            if json_output:
                click.echo(json.dumps(stats, indent=2))
            else:
                _echo(f"\nDone. {stats['types_count']} types exported to {output}")
            return

        if kernel_src is None:
            if arch is not None:
                click.echo(
                    "Warning: --arch has no effect without --build-kernel-gdt", err=True
                )
            if kernel_config is not None:
                click.echo(
                    "Warning: --kernel-config has no effect without --build-kernel-gdt",
                    err=True,
                )
            if no_tree_headers:
                click.echo(
                    "Warning: --no-tree-headers has no effect without --build-kernel-gdt",
                    err=True,
                )

        if alloc_map_config is not None and not alloc_map and not struct_map:
            click.echo(
                "Warning: --alloc-map-config has no effect without --alloc-map or --struct-map",
                err=True,
            )

        if binary is None:
            raise click.UsageError("Missing argument 'BINARY'.")

        if compiler is not None and language is None:
            raise click.UsageError("--compiler requires --language.")

        binary = binary.resolve()
        if output is None:
            output = Path.cwd() / f"{binary.stem}_decomp"

        output = output.resolve()

        _echo(f"Binary:  {binary}")
        _echo(f"Output:  {output}")
        if base_addr is not None:
            _echo(f"Base:    {base_addr}")
        if entry is not None:
            _echo(f"Entry:   {entry}")
        if language is not None:
            _echo(f"Lang:    {language}")
        if compiler is not None:
            _echo(f"CSpec:   {compiler}")
        if pdb is not None:
            _echo(f"PDB:     {pdb}")

        if struct_map:
            alloc_map = True
        if alloc_map:
            pcode = True

        decompile_binary(
            binary,
            output,
            timeout=timeout,
            combined=combined,
            pcode=pcode,
            listing_comments=listing_comments,
            alloc_map=alloc_map,
            struct_map=struct_map,
            alloc_map_config=alloc_map_config,
            ghidra_path=ghidra_path,
            base_addr=base_addr,
            entry=entry,
            language=language,
            compiler=compiler,
            resume=resume,
            workers=workers,
            include=include,
            exclude=exclude,
            function=function,
            gdt=tuple(str(path) for path in gdt),
            pdb=pdb,
            gzf=gzf,
            semgrep_config=semgrep_config,
            verbose_analysis=verbose_analysis,
            mermaid=mermaid,
            cpp_export=cpp_export,
            max_ram_percent=max_ram_percent,
            print_jvm_flags=print_jvm_flags,
            callgraph_depth=callgraph_depth,
            condense_threshold=condense_threshold,
            reachable=reachable,
            polish=not no_polish,
            aggressive=aggressive,
            max_payload_mb=max_payload_mb,
        )

        if json_output:
            click.echo(json.dumps(_build_json_summary(binary, output), indent=2))
        else:
            _echo(f"\nDone. Output at: {output}")

        manifest_path = output / "manifest.json"
        if manifest_path.exists():
            counts = json.loads(manifest_path.read_text(encoding="utf-8")).get(
                "counts", {}
            )
            code = _exit_code(counts, strict=strict)
            if code and not counts.get("successful", 0):
                click.echo("Error: no function could be decompiled", err=True)
            if code:
                sys.exit(code)
    except Exception as exc:
        if json_output:
            click.echo(json.dumps({"error": str(exc)}))
        raise
    finally:
        _quiet = False


if __name__ == "__main__":
    main()
