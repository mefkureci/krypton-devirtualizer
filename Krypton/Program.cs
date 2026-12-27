using System;
using System.Linq;
using Krypton.Core;
using Krypton.Pipeline;
using Console = Colorful.Console;

namespace Krypton
{
    internal class Program
    {
        public static Version CurrentVersion = new Version("1.0.0");

        private const int ExitCodeNoOutput = 2;

        private static void Main(string[] args)
        {
            var logger = new ConsoleLogger();
            Console.Title = $"Krypton - {CurrentVersion}";
            Environment.ExitCode = 0;

            var launchArguments = ParseArguments(args);
            var pauseOnExit = launchArguments.PauseOnExit;

            try
            {
                if (launchArguments.ShowHelp)
                {
                    WriteUsage(logger, isError: false);
                    return;
                }

                if (launchArguments.Error != null)
                    logger.Error(launchArguments.Error);

                if (launchArguments.Error != null || string.IsNullOrWhiteSpace(launchArguments.InputPath))
                {
                    WriteUsage(logger, isError: true);
                    Environment.ExitCode = 1;
                    return;
                }

                LogBuildProvenance(logger);

                var opts = new DevirtualizationOptions(launchArguments.InputPath, logger, launchArguments.OutputDirectory)
                {
                    StrictDiagnostics = launchArguments.StrictDiagnostics
                };
                // The option can only add the permission; KRYPTON_ALLOW_EXECUTION=1 may have given it already
                opts.AllowExecution |= launchArguments.AllowExecution;
                logger.Info($"Input: {opts.FilePath} | sha256:{opts.InputSha256}");
                if (opts.AllowExecution)
                    logger.Warning("Execution is allowed: the target's code runs with your rights, it can use your files and network. " +
                                   "Only use it in an isolated VM if you don't trust the target.");
                else
                    logger.Info("Static mode: the target's code isn't run.");

                var ctx = new DevirtualizationCtx(opts);

                var devirtualizer = new Devirtualizer(ctx);
                devirtualizer.Devirtualize();
                if (!devirtualizer.InventoryOnlyCompleted)
                {
                    devirtualizer.Save();
                    if (!devirtualizer.OutputWritten)
                    {
                        logger.Error("No output assembly was written.");
                        Environment.ExitCode = ExitCodeNoOutput;
                    }
                    else if (devirtualizer.FailedCaptures.Any())
                    {
                        logger.Error("Capture failed: " + string.Join(", ", devirtualizer.FailedCaptures) +
                                     ". The output is incomplete and probably doesn't run. The reason is in the lines with /err].");
                    }
                    else if (!opts.AllowExecution)
                    {
                        logger.Warning("The output is for reading. Steps that need the target's code were skipped, so it may not run. " +
                                       "For an output that runs, drop the target on Krypton-Calistir.cmd or use --allow-execution.");
                    }
                }
            }
            catch (Exception ex)
            {
                logger.Error($"Krypton failed: {ex.Message}");
                if (string.Equals(Environment.GetEnvironmentVariable("KRYPTON_LOG_EXCEPTIONS"), "1", StringComparison.Ordinal))
                    logger.Error(ex.ToString());
                Environment.ExitCode = 1;
            }
            finally
            {
                if (pauseOnExit)
                {
                    Console.WriteLine();
                    Console.WriteLine("Press any key to close...");
                    Console.ReadKey(intercept: true);
                }
            }
        }

        // A silently stale binary produces experiment results that look real and
        // are not. Print exactly which pipeline build is running so a run can
        // always be tied back to the code that produced it.
        private static void LogBuildProvenance(ConsoleLogger logger)
        {
            try
            {
                var assembly = typeof(Pipeline.Devirtualizer).Assembly;
                var path = assembly.Location;
                if (string.IsNullOrEmpty(path) || !System.IO.File.Exists(path))
                    return;

                var info = new System.IO.FileInfo(path);
                string hash;
                using (var stream = System.IO.File.OpenRead(path))
                using (var sha = System.Security.Cryptography.SHA256.Create())
                {
                    hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).Substring(0, 16);
                }

                logger.Info($"Pipeline build: {info.Name} | {info.LastWriteTimeUtc:yyyy-MM-dd HH:mm:ss}Z | sha256:{hash.ToLowerInvariant()}");
            }
            catch
            {
                // Provenance is diagnostic only; never let it stop a run.
            }
        }

        private static LauncherArguments ParseArguments(string[] args)
        {
            var parsed = new LauncherArguments
            {
                PauseOnExit = !string.Equals(
                    Environment.GetEnvironmentVariable("KRYPTON_NO_PAUSE"),
                    "1",
                    StringComparison.Ordinal)
            };

            args = args ?? Array.Empty<string>();
            for (var i = 0; i < args.Length; i++)
            {
                var arg = args[i];
                if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase))
                {
                    parsed.ShowHelp = true;
                    parsed.PauseOnExit = false;
                    continue;
                }

                if (string.Equals(arg, "--no-pause", StringComparison.OrdinalIgnoreCase))
                {
                    parsed.PauseOnExit = false;
                    continue;
                }

                if (string.Equals(arg, "--strict-diagnostics", StringComparison.OrdinalIgnoreCase))
                {
                    parsed.StrictDiagnostics = true;
                    continue;
                }

                if (string.Equals(arg, "--allow-execution", StringComparison.OrdinalIgnoreCase))
                {
                    parsed.AllowExecution = true;
                    continue;
                }

                if (string.Equals(arg, "--output", StringComparison.OrdinalIgnoreCase) &&
                    i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    parsed.OutputDirectory = args[++i];
                    continue;
                }

                if (!arg.StartsWith("--", StringComparison.Ordinal) &&
                    string.IsNullOrWhiteSpace(parsed.InputPath))
                {
                    parsed.InputPath = arg;
                    continue;
                }

                // Not ignored: a mistyped option would silently give another result
                parsed.Error = $"Unknown or incomplete argument: {arg}";
            }

            return parsed;
        }

        private static void WriteUsage(ConsoleLogger logger, bool isError)
        {
            const string usage = "Usage: Krypton.exe <input-assembly> [--allow-execution] [--output <directory>] [--strict-diagnostics] [--no-pause] [--help]";
            if (isError)
                logger.Error(usage);
            else
                logger.Info(usage);
            logger.Info("  --allow-execution  Run the target's code to restore NecroBit bodies, hidden calls and strings. Isolated VM only!");
            logger.Info("  Exit codes: 0 = output written, 1 = error, 2 = no output written");
        }

        private sealed class LauncherArguments
        {
            public string InputPath { get; set; }
            public bool StrictDiagnostics { get; set; }
            public bool PauseOnExit { get; set; }
            public bool ShowHelp { get; set; }
            public bool AllowExecution { get; set; }
            public string OutputDirectory { get; set; }
            public string Error { get; set; }
        }

    }
}
