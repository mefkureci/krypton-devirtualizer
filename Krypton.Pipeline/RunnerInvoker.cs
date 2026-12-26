using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Krypton.Core;

namespace Krypton.Pipeline
{
    // Krypton.Runner is a separate net48 process: it loads the protected assembly, runs
    // its code and reports what the protection computes at runtime. Every stage that
    // needs it goes through Invoke, so this is the only place that can start the target.
    internal static class RunnerInvoker
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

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

        // mode is null for the default mode (dump of the dynamic methods)
        public static bool Invoke(
            DevirtualizationOptions options,
            string mode,
            string outputPath,
            string logPrefix,
            Action<string> info,
            Action<string> warn,
            string[] extraArgs = null)
        {
            if (!options.AllowExecution)
            {
                // The file name contains the hash of the input, so it's from this input.
                // With extra arguments it could be the answer to another question.
                if (extraArgs == null && File.Exists(outputPath))
                {
                    options.Logger.Info($"[{logPrefix}] Using the earlier capture {outputPath}");
                    return true;
                }

                options.Logger.Warning(
                    $"[{logPrefix}] Skipped: it runs the target's code. Use --allow-execution in an isolated VM to enable it.");
                return false;
            }

            var runnerPath = FindExecutable();
            if (runnerPath == null)
            {
                warn?.Invoke($"[{logPrefix}] Krypton.Runner.exe not found.");
                return false;
            }

            try
            {
                // A file from an earlier run must not be taken for the result of this one
                File.Delete(outputPath);

                var args = new List<string>();
                if (mode != null)
                    args.Add(mode);
                args.Add(options.FilePath);
                args.Add(outputPath);
                if (extraArgs != null)
                    args.AddRange(extraArgs);

                var result = LimitedProcess.Run(runnerPath, args, Timeout);

                foreach (var line in result.Output.Split('\n'))
                    if (!string.IsNullOrWhiteSpace(line))
                        info?.Invoke($"  [{logPrefix}] {line.TrimEnd()}");
                foreach (var line in result.Error.Split('\n'))
                    if (!string.IsNullOrWhiteSpace(line))
                        warn?.Invoke($"  [{logPrefix}/err] {line.TrimEnd()}");

                if (result.TimedOut)
                    options.Logger.Warning($"[{logPrefix}] Runner was killed after {Timeout.TotalSeconds:F0} seconds.");

                return result.ExitCode == 0 && File.Exists(outputPath);
            }
            catch (Exception ex)
            {
                warn?.Invoke($"[{logPrefix}] Runner invocation failed: {ex.Message}");
                return false;
            }
        }
    }
}
