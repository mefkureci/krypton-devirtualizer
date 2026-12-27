using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Krypton.Core;

namespace Krypton.Pipeline
{
    // Krypton.Runner is a separate net48 process: it LOADS AND RUNS the protected assembly
    // and reports what the protection computes. It is a separate process, not a sandbox, so
    // every launch goes through this one place, which refuses unless the user opted in.
    internal static class RunnerInvoker
    {
        private const int DefaultTimeoutSeconds = 300;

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

        // Capture paths come from DevirtualizationOptions.GetCapturePath: the name contains the
        // hash of the input, so a file at that path was captured from exactly this input.
        public static bool HasEvidence(string evidencePath) => File.Exists(evidencePath);

        // Evidence already captured from this input (for example inside a VM and copied over)
        // is used as is; otherwise the runner captures it when execution is allowed.
        public static bool Obtain(DevirtualizationCtx ctx, string mode, string outputPath, string logPrefix)
        {
            if (!HasEvidence(outputPath))
                return Invoke(ctx, mode, outputPath, logPrefix);

            ctx.Options.Logger.Info($"[{logPrefix}] Using the earlier capture {outputPath}");
            return true;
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
                ctx.FailedCaptures.Add(logPrefix);
                logger.Warning($"[{logPrefix}] Krypton.Runner.exe not found.");
                return false;
            }

            try
            {
                // A leftover file must never pass for this run's result.
                File.Delete(outputPath);

                var arguments = new List<string>();
                if (mode != null)
                    arguments.Add(mode);
                arguments.Add(ctx.Options.FilePath);
                arguments.Add(outputPath);
                arguments.AddRange(extraArgs ?? Array.Empty<string>());

                var timeout = TimeSpan.FromSeconds(GetTimeoutSeconds());
                var result = LimitedProcess.Run(runnerPath, arguments, timeout);

                if (logOutput)
                    foreach (var line in SplitLines(result.Output))
                        logger.Info($"  [{logPrefix}] {line}");
                foreach (var line in SplitLines(result.Error))
                    logger.Warning($"  [{logPrefix}/err] {line}");

                if (result.TimedOut)
                {
                    logger.Warning(
                        $"[{logPrefix}] Runner did not finish within {timeout.TotalSeconds:F0}s and was stopped " +
                        "(KRYPTON_RUNNER_TIMEOUT_SECONDS changes the limit).");
                }

                if (result.ExitCode == 0 && File.Exists(outputPath))
                    return true;

                // It may be incomplete, and a later run would take it for a finished capture.
                ctx.FailedCaptures.Add(logPrefix);
                File.Delete(outputPath);
                return false;
            }
            catch (Exception ex)
            {
                ctx.FailedCaptures.Add(logPrefix);
                logger.Warning($"[{logPrefix}] Runner invocation failed: {ex.Message}");
                return false;
            }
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
    }
}
