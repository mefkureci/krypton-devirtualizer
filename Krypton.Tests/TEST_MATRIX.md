# Krypton Test Matrix

## Strategy Matrix

- Dispatcher discovery robustness across sparse and dense handler layouts
- Opcode mapping confidence and semantic repair convergence
- Semantic validator strictness: default vs. more aggressive unresolved-byte cleanup

## Automated Checks

- `dotnet test Krypton.sln`
  - Runs assembly load smoke test for managed PE output compatibility.
  - Runs sample-based regression for known local samples (`Crackme.exe`, `awesome_msil.exe`, `Offline_sales_bills_msil.exe`, `WindowsFormsApplication37.exe`, `WindowsFormsApplication41.exe`) in the repository folder, its parent or the folder in `KRYPTON_SAMPLES`; skipped if there's none. It's static by default. With `KRYPTON_TEST_ALLOW_EXECUTION=1` it also runs the samples' code and compares the behavior.
  - Checks that the target isn't run without `--allow-execution`, and that `Krypton.Runner` is killed if it hangs.

## IL Verification Pass

Use IL verification on rebuilt assemblies (outside this unit test project):

1. Run Krypton:
   - `dotnet run --project Krypton/Krypton.csproj -- <sample.exe>`
2. Verify emitted assembly:
   - `ilverify <sample-Devirtualized.exe> -r <runtime refs>`

If `ilverify` is not installed globally, install it as a .NET tool first.
