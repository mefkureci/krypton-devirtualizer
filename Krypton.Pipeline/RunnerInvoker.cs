using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Krypton.Core;

namespace Krypton.Pipeline
{
    // Krypton.Runner is a separate net48 process: it LOADS AND RUNS the protected assembly
    // and reports what the protection computes. It is a separate process, not a sandbox, so
    // every launch goes through this one place, which refuses unless the user opted in.
    internal static class RunnerInvoker
    {
        private const int DefaultTimeoutSeconds = 300;
        private const string StampSuffix = ".sha256";

        public static bool CanExecute(DevirtualizationCtx ctx)
        {
            return ctx?.Options != null &&
                   ctx.Options.AllowExecution &&
                   !IsInventoryOnly &&
                   FindExecutable() != null;
        }

        public static bool IsInventoryOnly => string.Equals(
            Environment.GetEnvironmentVariable("KRYPTON_INVENTORY_ONLY"), "1", StringComparison.Ordinal);

        public static string FindExecutable()
        {
            var baseDir = AppContext.BaseDirectory;
            var up4 = Path.Combine(baseDir, "..", "..", "..", "..");
            var candidates = new[]
            {
                Path.Combine(baseDir, "Krypton.Runner.exe"),
                Path.Combine(up4, "Krypton.Runner", "bin", "Release", "net48", "Krypton.Runner.exe"),
                Path.Combine(up4, "Krypton.Runner", "bin", "Debug", "net48", "Krypton.Runner.exe"),
            };

            return candidates.Select(Path.GetFullPath).FirstOrDefault(File.Exists);
        }

        // True when a dump was captured from exactly this input. Dumps are found by file
        // name, and two different samples are often both called sample.exe.
        public static bool HasFreshEvidence(DevirtualizationCtx ctx, string evidencePath)
        {
            try
            {
                var stampPath = evidencePath + StampSuffix;
                return File.Exists(evidencePath) && File.Exists(stampPath) &&
                       string.Equals(
                           File.ReadAllText(stampPath).Trim(),
                           HashInput(ctx.Options.FilePath),
                           StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static void StampEvidence(DevirtualizationCtx ctx, string evidencePath)
        {
            File.WriteAllText(evidencePath + StampSuffix, HashInput(ctx.Options.FilePath));
        }

        // Evidence already captured from this input (for example inside a VM and copied over)
        // is used as is; otherwise the runner captures it when execution is allowed.
        public static bool Obtain(DevirtualizationCtx ctx, string mode, string outputPath, string logPrefix)
        {
            return HasFreshEvidence(ctx, outputPath) || Invoke(ctx, mode, outputPath, logPrefix);
        }

        // mode == null selects the runner's default dynamic-method dump.
        public static bool Invoke(
            DevirtualizationCtx ctx,
            string mode,
            string outputPath,
            string logPrefix,
            string[] extraArgs = null,
            bool logOutput = true)
        {
            var logger = ctx.Options.Logger;
            if (!ctx.Options.AllowExecution || IsInventoryOnly)
            {
                logger.Info(
                    $"[{logPrefix}] skipped: this step runs the target assembly. " +
                    "Use --allow-execution inside an isolated VM to enable it.");
                return false;
            }

            var runnerPath = FindExecutable();
            if (runnerPath == null)
            {
                logger.Warning($"[{logPrefix}] Krypton.Runner.exe not found.");
                return false;
            }

            try
            {
                // A leftover file must never pass for this run's result.
                File.Delete(outputPath);
                File.Delete(outputPath + StampSuffix);

                var psi = new ProcessStartInfo { FileName = runnerPath };
                if (mode != null)
                    psi.ArgumentList.Add(mode);
                psi.ArgumentList.Add(ctx.Options.FilePath);
                psi.ArgumentList.Add(outputPath);
                foreach (var argument in extraArgs ?? Array.Empty<string>())
                    psi.ArgumentList.Add(argument);

                var timeout = TimeSpan.FromSeconds(GetTimeoutSeconds());
                if (!RunProcess(psi, timeout, out var exitCode, out var stdout, out var stderr))
                {
                    logger.Warning(
                        $"[{logPrefix}] Runner did not finish within {timeout.TotalSeconds:F0}s and was stopped " +
                        "(KRYPTON_RUNNER_TIMEOUT_SECONDS changes the limit).");
                    return false;
                }

                if (logOutput)
                    foreach (var line in SplitLines(stdout))
                        logger.Info($"  [{logPrefix}] {line}");
                foreach (var line in SplitLines(stderr))
                    logger.Warning($"  [{logPrefix}/err] {line}");

                if (exitCode != 0 || !File.Exists(outputPath))
                    return false;

                StampEvidence(ctx, outputPath);
                return true;
            }
            catch (Exception ex)
            {
                logger.Warning($"[{logPrefix}] Runner invocation failed: {ex.Message}");
                return false;
            }
        }

        // Returns false when the process had to be killed. Both pipes are drained while
        // waiting: reading them first would block for as long as the target keeps running.
        internal static bool RunProcess(
            ProcessStartInfo startInfo,
            TimeSpan timeout,
            out int exitCode,
            out string stdout,
            out string stderr)
        {
            startInfo.UseShellExecute = false;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.CreateNoWindow = true;

            using var process = Process.Start(startInfo);
            var outTask = process.StandardOutput.ReadToEndAsync();
            var errTask = process.StandardError.ReadToEndAsync();
            var finished = process.WaitForExit((int) timeout.TotalMilliseconds);
            if (!finished)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { /* it exited in between */ }
            }

            // A process the target started can keep the pipes open after the runner ends.
            Task.WhenAll(outTask, errTask).Wait(TimeSpan.FromSeconds(5));
            stdout = outTask.IsCompletedSuccessfully ? outTask.Result : string.Empty;
            stderr = errTask.IsCompletedSuccessfully ? errTask.Result : string.Empty;
            exitCode = finished ? process.ExitCode : -1;
            return finished;
        }

        private static int GetTimeoutSeconds()
        {
            var raw = Environment.GetEnvironmentVariable("KRYPTON_RUNNER_TIMEOUT_SECONDS");
            return int.TryParse(raw, out var seconds) && seconds > 0 && seconds <= 86_400
                ? seconds
                : DefaultTimeoutSeconds;
        }

        private static IEnumerable<string> SplitLines(string text) =>
            text.Split('\n').Select(line => line.TrimEnd()).Where(line => line.Length > 0);

        private static string HashInput(string path)
        {
            using var stream = File.OpenRead(path);
            using var sha = SHA256.Create();
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty);
        }
    }
}
