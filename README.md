# Krypton (Continuation Fork)

A **.NET Reactor devirtualizer** focused on producing a runnable, standalone devirtualized
output — not just a disassembly report. It reconstructs VM-protected methods back into real
CIL, recovers hidden call sites, restores NecroBit-stubbed method bodies, decrypts protected
strings/resources, and validates the result with automated load/JIT/differential checks —
all through a generic engine with no per-target hardcoding.

## Credits

This repository is based on the original work by PeterG75:

- Upstream: [https://github.com/PeterG75/Krypton](https://github.com/PeterG75/Krypton)

Huge credit to the upstream project for the foundation. This fork extends the pipeline,
runtime stability, and build workflow for modern `net8.0` usage, and adds a substantially
larger reconstruction engine on top (see [Releases](#releases) for what changed).

## What This Repo Does

Krypton processes a virtualized/protected assembly and reconstructs it back into ordinary,
readable IL:

1. `ResourceParsing` - locates the VM payload and decodes its layout (operands, strings, method keys).
2. `OpcodeMapping` - finds the handler switch method and maps VM byte -> semantic opcode via
   pattern matching, cross-method discrimination, and constraint solving (stack/CFG/type/data-flow).
3. `MethodDisassembling` - disassembles VM methods into an intermediate model.
4. `SemanticValidation` - runs a VM semantic validator (CFG + stack effects) and adjusts unsafe,
   low-confidence mappings; tracks anchors to a sound fixpoint.
5. `MethodRecompiling` - translates the VM model back into compilable CIL.
6. `MethodReplacing` - replaces virtualized method bodies with the recompiled ones.
7. `HiddenCallRecovery` - recovers .NET Reactor "Hide Method Calls" delegate-proxy stubs back
   into direct calls, including generic method signatures (nested generics, arrays, pointers,
   byref, assembly-scoped generic arguments).
8. `PostDeobfuscation` - renames obfuscated members, inlines trivial wrappers, simplifies
   control flow, and neutralizes leftover protection runtime.
9. `StringDecryption` - inlines .NET Reactor string-decoder call sites as literals (opt-in).
10. `ResourceDecryption` - restores AES+deflate protected embedded resources (opt-in).
11. **NecroBit body restoration** - detects stub-shaped method bodies left behind by the
    protector's runtime body-swap mechanism, captures the real bodies by running the target
    (needs `--allow-execution`), and reinjects them with correct locals/EH/maxstack.

Every classification and reconstruction step is evidence-driven (static structure, plus
runtime capture when execution is allowed) rather than hardcoded per-sample - the same engine runs unmodified against any
.NET Reactor-protected input.

## Practical Goal

This fork targets a devirtualized output that:
- preserves original runtime behavior,
- starts without native runtime crashes,
- remains executable and readable (in dnSpy/ILSpy) after full reconstruction,
- has no functional dependency on the .NET Reactor runtime.

## Build

### Requirements
- Windows x64 (tested/recommended)
- `.NET SDK 8.0 or newer`

### Recommended build
From repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\build-all.ps1 -Configuration Release
```

The script performs:
1. restore for main projects,
2. build for `Krypton.Core` and `Krypton.Pipeline`,
3. serial build for `Krypton` launcher (to avoid intermittent static-graph MSBuild restore/build edge cases).

### Manual build (Release Rebuild)
```powershell
dotnet build .\Krypton.Core\Krypton.Core.csproj -c Release -t:Rebuild
dotnet build .\Krypton.Pipeline\Krypton.Pipeline.csproj -c Release -t:Rebuild
dotnet msbuild .\Krypton\Krypton.csproj /t:Rebuild /p:Configuration=Release /m:1
```

One-liner equivalent:
```powershell
dotnet build .\Krypton.Core\Krypton.Core.csproj -c Release -t:Rebuild; dotnet build .\Krypton.Pipeline\Krypton.Pipeline.csproj -c Release -t:Rebuild; dotnet msbuild .\Krypton\Krypton.csproj /t:Rebuild /p:Configuration=Release /m:1
```

`Krypton.Runner` (the separate `net48` process used for runtime capture/validation) builds
as part of `Krypton.sln`:
```powershell
dotnet build .\Krypton.Runner\Krypton.Runner.csproj -c Release
```

### Tests
```powershell
dotnet test Krypton.sln -c Release
```
The sample test is reported as skipped when no sample is found. Put one in the repository folder or
set `KRYPTON_SAMPLES` to its folder. Its runtime checks also need `KRYPTON_ALLOW_EXECUTION=1`.

## Run

### One step: an output that runs (Windows)
Drop the protected file on **`Krypton-Calistir.cmd`** in the repository folder. It builds Krypton if needed, asks for
your consent because the target's code will be run, writes everything to a new folder next to the target, then
starts the output and says whether it runs, exits or crashes. The same from a terminal:

```powershell
powershell -ExecutionPolicy Bypass -File .\krypton-calistir.ps1 -Target <input-assembly.exe>
```

Exit codes: `0` the output started, `1` error or no consent, `3` the output doesn't start or crashes.

### Command line
```powershell
dotnet .\Krypton\bin\Release\net8.0\Krypton.dll <input-assembly.exe> --no-pause
```

or:
```powershell
.\Krypton\bin\Release\net8.0\Krypton.exe <input-assembly.exe> --no-pause
```

### Static mode and `--allow-execution`

By default the target is only read, its code isn't run. The steps that need it are skipped and listed
in the log: NecroBit bodies, hidden calls, runtime field values,
the return-value oracle, the payload trace and keyed strings. The
output is good for reading, but it may not run.

`--allow-execution` enables these steps. `Krypton.Runner` then loads the target and runs its static
constructors and form constructors **with your rights: it can use your files and the network**. The time
limit (300 seconds per step, `KRYPTON_RUNNER_TIMEOUT_SECONDS` changes it) and the memory limit (2 GB) only keep it from hanging the analysis.

| Target | Use |
|---|---|
| Malware, or a file you don't trust | Static mode, or `--allow-execution` in a VM without network that you revert afterwards |
| A CTF challenge or your own program | `--allow-execution`, a VM is still the safe choice |

The captured data is saved as `<name>-<start of the SHA-256>-*.json`. If you copy these files from the VM
to the output directory, static mode uses the NecroBit bodies, hidden calls, field values and strings in them.
With `--allow-execution`, existing files are reused too; delete them to capture the data again.

### Options

| Option | Meaning |
|---|---|
| `--allow-execution` | Run the target's code, see above. `KRYPTON_ALLOW_EXECUTION=1` does the same |
| `--output <directory>` | Write all files there instead of next to the target |
| `--strict-diagnostics` | Stricter diagnostics |
| `--no-pause` | Don't wait for a key at the end |

Exit codes: `0` output written (or an inventory-only run finished), `1` error, `2` no output written.

### Drag and drop usage (Windows)
You can drag a target `.exe` (or `.dll`) file directly onto `Krypton.exe`.
Krypton receives the dropped file path as argument and runs devirtualization for that input in static mode.
Set `KRYPTON_ALLOW_EXECUTION=1` to let dropped files run too.

## Output
For `sample.exe`:
- patched output: `sample-Devirtualized.exe`
- report: `sample-Devirtualized-report.txt`

What can be solved is solved, and one method that can't be doesn't cost the others their output. The log
and the report say what each VM method is:

| Status | In the output |
|---|---|
| solved | The rebuilt code |
| guess | The rebuilt code. It's valid, but another reading of a VM byte would be too; the report names the byte |
| not solved, still protected | The body it had, and the NET Reactor runtime stays because the method needs it. Reactor may still notice that the file was changed |
| not solved, for reading only | The rebuilt code, which won't run. Only if the original body is an empty NecroBit stub |
| not solved, no code | The empty stub. What is known about it is in the report |

If the input has no VM methods and only the cleanup stage changed something, the output is still
written, with a warning. It is meant for reading: whatever is still protected stays protected, and
the file may not run.

## Useful Environment Variables

### UX / logging
- `KRYPTON_NO_PAUSE=1`
- `KRYPTON_LOG_VM_MAP=1`
- `KRYPTON_LOG_LOCAL_TYPES=1`
- `KRYPTON_LOG_EXCEPTIONS=1`

### Running the target
- `KRYPTON_ALLOW_EXECUTION=1` (same as `--allow-execution`; the input WILL run on this machine)
- `KRYPTON_RUNNER_TIMEOUT_SECONDS=300` (time limit for each run of the target)
- `KRYPTON_INVENTORY_ONLY=1` never runs the target, whatever the other settings say

### Mapping behavior
- `KRYPTON_ENABLE_AGGRESSIVE_LAST_RESORT=1` (enables aggressive tie-breaks in rare-opcode inference; default is strict/safety-first)
- `KRYPTON_STRICT_MAPPING=1` (rejects any non-exact opcode assignment)
- `KRYPTON_GLOBAL_STACK_SOLVER=1` (enables the cross-method stack-constraint solver for ambiguous bytes)
- `KRYPTON_TYPE_CONSTRAINTS=1` (enables type-flow constraint anchoring)

### NecroBit body restoration
- `KRYPTON_ENABLE_NECROBIT_BODY_RESTORE=1` / `KRYPTON_DISABLE_NECROBIT_BODY_RESTORE=1`

### Runtime stabilization
- `KRYPTON_DISABLE_HASHTABLE_SANITIZE=1`
- `KRYPTON_DISABLE_WINFORMS_GUARD_BYPASS=1`
- `KRYPTON_DISABLE_STRING_ANTI_MANIPULATION_PATCH=1`
- `KRYPTON_DISABLE_SHARED_BOOTSTRAP_NEUTRALIZE=1`
- `KRYPTON_DISABLE_STARTUP_GUARD=1`
- `KRYPTON_DISABLE_ALL_BOOTSTRAP_CCTORS=1`

### Hidden-call recovery and cleanup
- `KRYPTON_HCR_ENABLE=0` (disables `HiddenCallRecovery`; on by default)
- `KRYPTON_CLEAN_ENABLE=0` (master kill-switch for `PostDeobfuscation`; on by default)
- `KRYPTON_STRING_DECRYPT=1` (enables `StringDecryption`; off by default)
- `KRYPTON_RESOURCE_DECRYPT=1` (enables `ResourceDecryption`; off by default)

### Write / patch behavior
- `KRYPTON_ALLOW_PARTIAL_OUTPUT=0` (no output at all while some VM opcodes are unresolved)
- `KRYPTON_ALLOW_STABILIZATION_ONLY_OUTPUT=1` (allows output even with zero recompiled methods, applying only stabilization patches)
- `KRYPTON_USE_INPLACE_PATCH=1` (forces in-place patch mode instead of default rewrite mode)
- `KRYPTON_STRIP_MALFORMED_ATTRIBUTES=1`

There are additional low-level tuning/diagnostic variables for the opcode-scoring, semantic
validation, and cleanup stages (`KRYPTON_LOG_*`, `KRYPTON_DUMP_*`, `KRYPTON_CLEAN_*`, `KRYPTON_VM_TRACE_*`);
the ones above cover normal usage. Grep the pipeline sources for `KRYPTON_` for the full set.

## Krypton.Runner

`Krypton.Runner` is a separate `net48` process used by the pipeline (and available standalone) to
capture runtime-only evidence. **It is not a sandbox: it runs the target's code with your rights.**
The pipeline only starts it with `--allow-execution`; if you start it yourself, it always runs the target.
It's used for:
type-initializer execution, JIT preparation, NecroBit body materialization, hidden-call target
resolution, and keyed-string evaluation. Two diagnostic modes worth knowing about:

- `--standalone-check <exe>` - loads the assembly, runs every type initializer, and
  JIT-prepares every method; reports failures grouped by exception kind. This is the core
  regression harness used to compare a devirtualized output against its original baseline.
- `--necrobit-dump <exe> <out.json>` - what the pipeline uses: the code of every stubbed method, from the
  protector's in-memory table or written over the stub, with locals, exception handlers and stack size.
- `--necrobit-body-dump-all <exe> <out.json>` - classifies every method by on-disk body shape,
  then captures the real materialized body for every detected stub in one deterministic,
  resumable pass (no manual token lists).

## Auxiliary Tooling (`tools/`)

The repository includes helper utilities for pattern and runtime investigation:
- `PatternProbe`
- `HandlerDump`
- `MethodFullDump`
- `MethodBodyPayloadProbe`
- `ProtectionMap`

These tools help during opcode mapping extension, payload-body inspection, and protection-regression analysis.

## Known Limitations
- Not all Reactor families are fully covered; mapping still depends on observable handler patterns.
- If unknown VM bytes remain, affected methods are intentionally skipped (safety-first).
- A small number of opcode bytes can be provably ambiguous from static+runtime evidence alone
  (e.g. inside self-verifying anti-tamper routines); these are handled via explicit
  method-local semantic-equivalence proofs or neutralized rather than guessed.

## Recommended Roadmap
1. Fully generalize pattern verification (less name-based hints, more signature/data-flow based matching).
2. Extend coverage for remaining opcodes in very large methods (for example `<Module>` and complex UI flows).
3. Add automated multi-sample test matrix (build + devirt + smoke-run).
4. Add before/after metrics export for objective validation.

## Releases

See [GitHub Releases](https://github.com/dawwinci/krypton-devirtualizer/releases) for tagged
builds and full changelogs. Highlights of the current release:

- **Full CLR opcode universe coverage** for the VM instruction set: added the missing
  arithmetic/overflow, unsigned, conversion, and comparison-branch families to a single
  self-validating opcode catalog (`VMOpCodeCatalog`) that fails fast if the enum and its
  metadata ever drift apart, instead of hand-maintained tables scattered across the pipeline.
- **Generic hidden-call signature reconstruction**: fixed a depth-tracking bug that silently
  broke *all* generic-type parsing in call-site reconstruction, added the missing primitive
  element types, and added support for the reflection-style assembly-qualified generic name
  format alongside dnlib's own format - together these close an entire class of
  `MissingMethodException` failures on generic-instance return/parameter types (nested
  generics, arrays, pointers, byref, assembly-scoped type arguments all supported).
  Cross-checked with a corlib-vs-facade-assembly scope-resolution fix so imports bind to the
  runtime's real declaring assembly instead of a forwarding facade.
  See [`Krypton.Pipeline/Stages/HiddenCallRecovery.cs`](Krypton.Pipeline/Stages/HiddenCallRecovery.cs).
- **Correct maxstack on reinjected bodies**: method bodies rebuilt from captured NecroBit IL
  now keep their captured `MaxStackSize` instead of relying on auto-recomputation, which could
  undercount and produce an invalid program. Closes a class of `InvalidProgramException`
  failures on reinjected bodies.
- **Wholesale NecroBit restoration**: `--necrobit-body-dump-all` replaces one-off, per-method
  body capture with a single deterministic, resumable, assembly-wide pass that classifies every
  method by on-disk shape and captures every detected stub's real body through the separate
  runtime host - no manual token lists.
- **Bulk keyed-string evidence at scale**: keyed-string evaluation now batches through an
  `@file` argument instead of individual command-line arguments, removing the OS command-line
  length ceiling when resolving thousands of decoder sites in one pass.
- **New generic standalone validation harness** (`--standalone-check`): loads the output,
  runs every type initializer and JIT-prepares every method, and reports failures grouped by
  exception kind - the baseline regression tool used to confirm a devirtualized output matches
  its original assembly's runtime behavior exactly, with no restoration-introduced failures.
- **New cross-method opcode discrimination stages**: `GlobalStackConstraintSolver`,
  `TypeConstraintAnchoring`, `KnownPlaintextCryptoAnchoring`, `DispatcherValidation`,
  `SoundOpcodeFixpoint`/`SoundOpcodeInventory`, and `BoundedStateWorklist` - a set of opt-in,
  evidence-only solvers that resolve otherwise-ambiguous VM opcode bytes using cross-method
  stack/CFG/type/data-flow constraints and runtime-observed plaintext, without ever voting,
  scoring, or guessing a mapping into existence.

All of the above were validated end-to-end against real .NET Reactor-protected binaries during
development (full pipeline run, whole-assembly `--standalone-check` regression against the
original baseline, and differential output comparison) - sample-specific artifacts are kept out
of this repository (see `.gitignore`), but the fixes themselves are fully generic and apply to
any Reactor-protected input.

## Disclaimer
This project is intended for research, interoperability, and technical understanding of
virtualized/obfuscated code in lawful contexts (e.g. security research, malware analysis,
recovering your own legitimately-owned software). Do not use it against software you do not
have the right to analyze.
