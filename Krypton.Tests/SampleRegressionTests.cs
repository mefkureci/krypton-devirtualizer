using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using Krypton.Core;
using Krypton.Pipeline;
using Krypton.Tests.Harness;
using Xunit;

namespace Krypton.Tests
{
    public class SampleRegressionTests
    {
        [SampleFact]
        [Trait("Category", "Regression")]
        public void Devirtualize_KnownSamples_WhenAvailable()
        {
            var samplePaths = DiscoverSamplePaths();
            var repoRoot = ResolveRepoRoot();
            var runnerPath = FindRunnerExecutable(repoRoot);

            foreach (var samplePath in samplePaths)
            {
                var options = new DevirtualizationOptions(samplePath, new TestLogger())
                {
                    StrictDiagnostics = false
                };
                var ctx = new DevirtualizationCtx(options);
                var devirtualizer = new Devirtualizer(ctx);

                devirtualizer.Devirtualize();
                devirtualizer.Save();

                Assert.NotNull(ctx.VirtualizedMethods);
                Assert.True(ctx.VirtualizedMethods.Count > 0, $"No VM methods found for sample: {samplePath}");

                Assert.True(devirtualizer.OutputWritten, $"No output was written for sample: {samplePath}");
                Assert.NotEmpty(AsmResolver.DotNet.ModuleDefinition.FromFile(options.OutPath).GetAllTypes());

                // Everything below runs the sample, so it needs the same permission as the tool.
                if (!options.AllowExecution)
                    continue;

                if (runnerPath != null)
                {
                    var structuralOk = RunStandaloneCheck(runnerPath, options.OutPath);
                    Assert.True(structuralOk, $"--standalone-check reported load/cctor/JIT failures for {options.OutPath}");
                }

                if (!IsGuiAssembly(ctx.Module))
                {
                    var diff = BehavioralDiffRunner.Run(samplePath, options.OutPath, Array.Empty<string>(), TimeSpan.FromSeconds(15));
                    Assert.True(diff.MatchesBaseline, $"Behavioral diff failed for {samplePath}: {diff.Explanation}");
                }
            }
        }

        private static string ResolveRepoRoot()
        {
            var baseDir = AppContext.BaseDirectory;
            // <root>/Krypton.Tests/bin/<configuration>/net8.0/
            return Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", ".."));
        }

        private static string FindRunnerExecutable(string repoRoot)
        {
            var candidates = new[]
            {
                Path.Combine(repoRoot, "Krypton.Runner", "bin", "Release", "net48", "Krypton.Runner.exe"),
                Path.Combine(repoRoot, "Krypton.Runner", "bin", "Debug", "net48", "Krypton.Runner.exe"),
            };
            return candidates.Select(Path.GetFullPath).FirstOrDefault(File.Exists);
        }

        // Runs Krypton.Runner's own --standalone-check (loads the assembly, runs every type
        // initializer, JIT-prepares every method) - the CLR is the real oracle for whether
        // recompiled IL is valid, so this is preferred over re-simulating verification rules.
        private static bool RunStandaloneCheck(string runnerPath, string targetPath)
        {
            try
            {
                var psi = new ProcessStartInfo(runnerPath);
                psi.ArgumentList.Add("--standalone-check");
                psi.ArgumentList.Add(targetPath);
                return RunnerInvoker.RunProcess(psi, TimeSpan.FromSeconds(60), out var exitCode, out _, out _) &&
                       exitCode == 0;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsGuiAssembly(AsmResolver.DotNet.ModuleDefinition module)
        {
            return module.AssemblyReferences.Any(r =>
                string.Equals(r.Name, "System.Windows.Forms", StringComparison.OrdinalIgnoreCase));
        }

        internal static List<string> DiscoverSamplePaths()
        {
            var knownSamples = new[]
            {
                "Crackme.exe",
                "awesome_msil.exe",
                "Offline_sales_bills_msil.exe",
                "WindowsFormsApplication37.exe",
                "WindowsFormsApplication41.exe"
            };

            var repoRoot = ResolveRepoRoot();
            var workspaceRoot = Path.GetFullPath(Path.Combine(repoRoot, ".."));

            var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                repoRoot,
                workspaceRoot
            };
            var configured = Environment.GetEnvironmentVariable("KRYPTON_SAMPLES");
            if (!string.IsNullOrWhiteSpace(configured))
                candidates.Add(configured);

            var results = new List<string>();
            foreach (var root in candidates)
            {
                foreach (var sampleName in knownSamples)
                {
                    var path = Path.Combine(root, sampleName);
                    if (!File.Exists(path))
                        continue;
                    if (!IsManagedAssembly(path))
                        continue;
                    if (!results.Contains(path, StringComparer.OrdinalIgnoreCase))
                        results.Add(path);
                }
            }

            return results;
        }

        private static bool IsManagedAssembly(string path)
        {
            try
            {
                using var stream = File.OpenRead(path);
                using var peReader = new PEReader(stream, PEStreamOptions.LeaveOpen);
                return peReader.HasMetadata;
            }
            catch
            {
                return false;
            }
        }

        // Without samples the test shows up as skipped; passing would claim a check that never ran.
        private sealed class SampleFactAttribute : FactAttribute
        {
            public SampleFactAttribute()
            {
                if (DiscoverSamplePaths().Count == 0)
                    Skip = "No sample found. Put one in the repository folder or set KRYPTON_SAMPLES to its folder.";
            }
        }

        private sealed class TestLogger : ILogger
        {
            public void Success(string message)
            {
            }

            public void Warning(string message)
            {
            }

            public void Error(string message)
            {
            }

            public void Info(string message)
            {
            }

            public void InfoStr(string message, string message2)
            {
            }
        }
    }
}
