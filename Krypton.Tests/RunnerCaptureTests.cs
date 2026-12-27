using System.Text.Json;
using Krypton.Pipeline;
using Xunit;

namespace Krypton.Tests
{
    // What the runner needs from dnlib (reading the code of a DynamicMethod) and from Harmony
    // (keeping the target from ending the process). An update of either must not change this.
    public sealed class RunnerCaptureTests : IDisposable
    {
        private const string Source = @"
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Reflection.Emit;

public delegate int HiddenCall(string text);

public static class Proxies
{
    public static HiddenCall Hidden;

    static Proxies()
    {
        var method = new DynamicMethod(""x"", typeof(int), new[] { typeof(string) }, typeof(Proxies).Module, true);
        var il = method.GetILGenerator();
        var result = il.DeclareLocal(typeof(int));
        il.BeginExceptionBlock();
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldstr, ""krypton"");
        il.Emit(OpCodes.Call, typeof(string).GetMethod(""Concat"", new[] { typeof(string), typeof(string) }));
        il.Emit(OpCodes.Callvirt, typeof(string).GetProperty(""Length"").GetGetMethod());
        il.Emit(OpCodes.Ldsfld, typeof(Proxies).GetField(""Number""));
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Stloc, result);
        il.Emit(OpCodes.Newobj, typeof(List<int>).GetConstructor(Type.EmptyTypes));
        il.Emit(OpCodes.Pop);
        il.BeginCatchBlock(typeof(InvalidOperationException));
        il.Emit(OpCodes.Pop);
        il.EndExceptionBlock();
        il.Emit(OpCodes.Ldloc, result);
        il.Emit(OpCodes.Ldc_I4, 123456);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ret);
        Hidden = (HiddenCall) method.CreateDelegate(typeof(HiddenCall));
    }

    public static int Number = 5;
}

public static class Program
{
    public static int Main() { return Proxies.Hidden(""a""); }
}";

        private const string Guard = "public static class Guard { static Guard() { System.Environment.Exit(77); } }";

        private readonly string _directory = Directory.CreateTempSubdirectory("krypton-capture-").FullName;

        public void Dispose()
        {
            try { Directory.Delete(_directory, true); }
            catch (IOException) { }
        }

        [WindowsFact]
        public void TheCodeOfAHiddenCallIsCaptured() => CheckHiddenCall(Source);

        [WindowsFact]
        public void TheCodeOfAHiddenCallIsCaptured_WhenTheTargetExits() => CheckHiddenCall(Source + Guard);

        private void CheckHiddenCall(string source)
        {
            var output = Path.Combine(_directory, "dump.json");
            Run(BuildTarget(source), output);

            using var dump = JsonDocument.Parse(File.ReadAllText(output));
            var method = dump.RootElement.GetProperty("Methods").EnumerateArray()
                .Single(m => m.GetProperty("SourceField").GetString().StartsWith("Proxies::Hidden", StringComparison.Ordinal));
            var code = method.GetProperty("Instructions").EnumerateArray().ToList();
            string Text(JsonElement e, string name) =>
                e.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            var members = code.Select(i => Text(i, "DeclType") + "::" + Text(i, "MemberName")).ToList();

            Assert.Equal("System.Int32", Text(method, "ReturnType"));
            Assert.Equal("System.Int32", Text(Assert.Single(method.GetProperty("Locals").EnumerateArray()), "Type"));
            Assert.Contains(code, i => Text(i, "StringValue") == "krypton");
            Assert.Contains(code, i => i.TryGetProperty("IntValue", out var v) && v.ValueKind == JsonValueKind.Number && v.GetInt64() == 123456);
            Assert.Contains("System.String::Concat", members);
            Assert.Contains("System.String::get_Length", members);
            Assert.Contains("Proxies::Number", members);
            Assert.Contains(members, m => m.StartsWith("System.Collections.Generic.List`1", StringComparison.Ordinal) && m.EndsWith("::.ctor", StringComparison.Ordinal));
            Assert.All(code.Where(i => Text(i, "MemberName") == "Concat"), i => Assert.Equal("mscorlib", Text(i, "DeclAssembly")));
            var handler = Assert.Single(method.GetProperty("ExceptionHandlers").EnumerateArray());
            Assert.Equal("System.InvalidOperationException", Text(handler, "CatchType"));
            Assert.True(handler.GetProperty("TryEnd").GetInt32() > handler.GetProperty("TryStart").GetInt32());
        }

        [WindowsFact]
        public void ATargetThatExits_DoesNotEndTheCapture()
        {
            var output = Path.Combine(_directory, "bodies.json");
            Run(BuildTarget(Source + Guard), output, "--necrobit-dump");
        }

        private static void Run(string target, string output, params string[] mode)
        {
            var runner = RunnerInvoker.FindExecutable();
            Assert.True(runner != null, "Krypton.Runner.exe not found, run build-all.ps1 first");
            var result = LimitedProcess.Run(
                runner, mode.Append(target).Append(output).ToArray(), TimeSpan.FromSeconds(60));
            Assert.True(result.ExitCode == 0 && File.Exists(output), result.ExitCode + "\n" + result.Output + result.Error);
        }

        private string BuildTarget(string code)
        {
            var source = Path.Combine(_directory, "target.cs");
            var target = Path.Combine(_directory, "target.exe");
            File.WriteAllText(source, code);
            var compiler = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
            var result = LimitedProcess.Run(
                compiler, new[] { "/nologo", "/out:" + target, source }, TimeSpan.FromSeconds(60));
            Assert.True(File.Exists(target), result.Output + result.Error);
            return target;
        }
    }
}
