using System.Diagnostics;
using System.Runtime.InteropServices;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using Krypton.Core;
using Krypton.Pipeline;
using Xunit;

namespace Krypton.Tests
{
    public sealed class WindowsFactAttribute : FactAttribute
    {
        public WindowsFactAttribute()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                Skip = "Krypton.Runner needs .NET Framework";
        }
    }

    public sealed class ExecutionControlTests : IDisposable
    {
        private readonly string _directory = Directory.CreateTempSubdirectory("krypton-tests-").FullName;
        private readonly TestLogger _logger = new TestLogger();

        public void Dispose()
        {
            try { Directory.Delete(_directory, true); }
            catch (IOException) { }
        }

        [Fact]
        public void TheTargetIsNotRunByDefault()
        {
            var options = new DevirtualizationOptions(CreateTarget("target.exe", out var marker), _logger);

            Assert.False(options.AllowExecution);
            Assert.False(RunDefaultMode(options));
            Assert.False(File.Exists(marker), "the target's code was run");
            Assert.Contains(_logger.Messages, m => m.Contains("--allow-execution"));
        }

        [WindowsFact]
        public void TheTargetIsRunIfItIsAllowed()
        {
            Assert.True(RunnerInvoker.FindExecutable() != null, "Krypton.Runner.exe not found, run build-all.ps1 first");
            var options = new DevirtualizationOptions(CreateTarget("target.exe", out var marker), _logger) { AllowExecution = true };

            Assert.True(RunDefaultMode(options), string.Join("\n", _logger.Messages));
            // Shows that the marker is a valid check in the test above
            Assert.True(File.Exists(marker), string.Join("\n", _logger.Messages));
        }

        [Fact]
        public void AnEarlierCaptureIsUsedWithoutRunningTheTarget()
        {
            var options = new DevirtualizationOptions(CreateTarget("target.exe", out var marker), _logger);
            var path = options.GetCapturePath("dynamic-dump.json");
            File.WriteAllText(path, "{}");

            Assert.True(RunDefaultMode(options));
            Assert.False(File.Exists(marker));
            // With arguments it could be the answer to another question
            Assert.False(RunnerInvoker.Invoke(new DevirtualizationCtx(options), "--eval-strings", path, "Test", new[] { "1" }));
        }

        [Fact]
        public void AnotherFileWithTheSameNameGetsAnotherCapturePath()
        {
            var path = Path.Combine(_directory, "sample.exe");
            File.WriteAllText(path, "one");
            var first = new DevirtualizationOptions(path, _logger);
            File.WriteAllText(path, "two");
            var second = new DevirtualizationOptions(path, _logger);

            Assert.NotEqual(first.GetCapturePath("necrobit-dump.json"), second.GetCapturePath("necrobit-dump.json"));
            Assert.Equal("7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed", first.InputSha256);
        }

        [Fact]
        public void EverythingIsWrittenToTheOutputDirectory()
        {
            var path = Path.Combine(_directory, "sample.exe");
            File.WriteAllText(path, "one");
            var output = Path.Combine(_directory, "new", "output");
            var options = new DevirtualizationOptions(path, _logger, output);

            Assert.True(Directory.Exists(output));
            Assert.Equal(output, Path.GetDirectoryName(options.OutPath));
            Assert.Equal(output, Path.GetDirectoryName(options.GetCapturePath("x.json")));
        }

        [Fact]
        public void AProcessThatHangsIsKilled()
        {
            var watch = Stopwatch.StartNew();
            var result = RunShell("ping -n 60 127.0.0.1", "sleep 60", TimeSpan.FromSeconds(2));

            Assert.True(result.TimedOut);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), $"it took {watch.Elapsed}");
        }

        [Fact]
        public void AProcessThatWritesALotToStandardErrorDoesNotHang()
        {
            var result = RunShell(
                "for /L %i in (1,1,3000) do @echo 0123456789012345678901234567890123456789 1>&2",
                "i=0; while [ $i -lt 3000 ]; do echo 0123456789012345678901234567890123456789 >&2; i=$((i+1)); done",
                TimeSpan.FromSeconds(60));

            Assert.Equal(0, result.ExitCode);
            Assert.True(result.Error.Length >= 3000 * 41, $"length: {result.Error.Length}");
        }

        [WindowsFact]
        public void AProcessThatIsLeftBehindIsKilled()
        {
            var watch = Stopwatch.StartNew();
            var before = Process.GetProcessesByName("PING").Length;
            var result = LimitedProcess.Run("cmd.exe", new[] { "/c", "start /b ping -n 60 127.0.0.1" }, TimeSpan.FromSeconds(10));

            Assert.Equal(0, result.ExitCode);
            Thread.Sleep(500);
            Assert.Equal(before, Process.GetProcessesByName("PING").Length);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), $"it took {watch.Elapsed}");
        }

        private bool RunDefaultMode(DevirtualizationOptions options) =>
            RunnerInvoker.Obtain(new DevirtualizationCtx(options), null, options.GetCapturePath("dynamic-dump.json"), "Test");

        private static LimitedProcess.Result RunShell(string windows, string other, TimeSpan timeout) =>
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
                ? LimitedProcess.Run("cmd.exe", new[] { "/c", windows }, timeout)
                : LimitedProcess.Run("/bin/sh", new[] { "-c", other }, timeout);

        // An assembly with a static constructor that creates the marker file
        private string CreateTarget(string name, out string marker)
        {
            marker = Path.Combine(_directory, "marker.txt");
            var module = new ModuleDefinition(name, KnownCorLibs.MsCorLib_v4_0_0_0);
            var assembly = new AssemblyDefinition("target", new Version(1, 0, 0, 0));
            assembly.Modules.Add(module);

            var types = module.CorLibTypeFactory;
            var writeAllText = types.CorLibScope
                .CreateTypeReference("System.IO", "File")
                .CreateMemberReference("WriteAllText", MethodSignature.CreateStatic(types.Void, new TypeSignature[] { types.String, types.String }))
                .ImportWith(module.DefaultImporter);

            var type = new TypeDefinition(null, "Startup", TypeAttributes.Public | TypeAttributes.Class, types.Object.Type);
            var cctor = new MethodDefinition(".cctor",
                MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.SpecialName | MethodAttributes.RuntimeSpecialName,
                MethodSignature.CreateStatic(types.Void));
            cctor.CilMethodBody = new CilMethodBody();
            var instructions = cctor.CilMethodBody.Instructions;
            instructions.Add(CilOpCodes.Ldstr, marker);
            instructions.Add(CilOpCodes.Ldstr, "the target's code was run");
            instructions.Add(CilOpCodes.Call, writeAllText);
            instructions.Add(CilOpCodes.Ret);
            type.Methods.Add(cctor);
            module.TopLevelTypes.Add(type);

            var path = Path.Combine(_directory, name);
            module.Write(path);
            return path;
        }

        private sealed class TestLogger : ILogger
        {
            public List<string> Messages { get; } = new List<string>();
            public void Success(string message) => Messages.Add(message);
            public void Warning(string message) => Messages.Add(message);
            public void Error(string message) => Messages.Add(message);
            public void Info(string message) => Messages.Add(message);
            public void InfoStr(string message, string message2) => Messages.Add(message + message2);
        }
    }
}
