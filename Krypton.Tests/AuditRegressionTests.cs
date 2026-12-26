using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using Krypton.Core;
using Krypton.Core.Architecture;
using Krypton.Core.Parser;
using Krypton.Core.PatternMatching;
using Krypton.Pipeline;
using Krypton.Pipeline.Stages;
using Xunit;

namespace Krypton.Tests
{
    public class AuditRegressionTests : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("krypton-tests").FullName;

        public void Dispose() => Directory.Delete(_dir, recursive: true);

        private sealed class ListLogger : ILogger
        {
            public List<string> Lines { get; } = new List<string>();
            public void Success(string message) => Lines.Add(message);
            public void Warning(string message) => Lines.Add(message);
            public void Error(string message) => Lines.Add(message);
            public void Info(string message) => Lines.Add(message);
            public void InfoStr(string message, string message2) => Lines.Add(message + message2);
        }

        private static MethodDefinition NewMethod(ModuleDefinition module)
        {
            var type = new TypeDefinition("N", "T", TypeAttributes.Public, module.CorLibTypeFactory.Object.Type);
            module.TopLevelTypes.Add(type);
            var method = new MethodDefinition(
                "M", MethodAttributes.Static | MethodAttributes.Public,
                MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
            type.Methods.Add(method);
            method.CilMethodBody = new CilMethodBody();
            return method;
        }

        // The cleanup stage renames one-letter names, which would count as a change.
        private static void GiveReadableNames(MethodDefinition method)
        {
            method.Name = "Calculate";
            method.DeclaringType.Name = "Customer";
            method.DeclaringType.Namespace = "Company";
        }

        private DevirtualizationCtx ContextFor(ModuleDefinition module)
        {
            var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".dll");
            module.Write(path);
            return new DevirtualizationCtx(new DevirtualizationOptions(path, new ListLogger()) { AllowExecution = false });
        }

        private static int CountIssues(MethodDefinition method) => CilBodyStackAnalyzer.Analyze(
            null,
            new VMMethod(1) { Parent = method },
            new RecompiledMethodArtifact(method.CilMethodBody, new List<VMInstruction>())).TotalIssues;

        public static IEnumerable<object[]> BinaryOpCodes() =>
            new[] { CilOpCodes.Add, CilOpCodes.And, CilOpCodes.Mul, CilOpCodes.Div, CilOpCodes.Cgt, CilOpCodes.Shr_Un }
                .Select(op => new object[] { op });

        [Theory]
        [MemberData(nameof(BinaryOpCodes))]
        public void StackAnalyzer_SeesErrorsAfterEveryBinaryOpCode(CilOpCode op)
        {
            var method = NewMethod(new ModuleDefinition("x.dll"));
            var il = method.CilMethodBody.Instructions;
            il.Add(CilOpCodes.Ldc_I4_1);
            il.Add(CilOpCodes.Ldc_I4_2);
            il.Add(op);
            il.Add(CilOpCodes.Pop);
            var extraPop = il.Add(CilOpCodes.Pop);
            il.Add(CilOpCodes.Ret);
            Assert.Equal(1, CountIssues(method));

            il.Remove(extraPop);
            Assert.Equal(0, CountIssues(method));

            il.RemoveAt(il.Count - 1); // no ret: runs off the end
            Assert.Equal(1, CountIssues(method));
        }

        [Fact]
        public void StackAnalyzer_FilterAndItsHandlerStartWithTheException()
        {
            var method = NewMethod(new ModuleDefinition("x.dll"));
            var body = method.CilMethodBody;
            var il = body.Instructions;
            var ret = new CilInstruction(CilOpCodes.Ret);
            var tryStart = il.Add(CilOpCodes.Leave, ret.CreateLabel());
            var filter = il.Add(CilOpCodes.Pop);
            il.Add(CilOpCodes.Ldc_I4_1);
            il.Add(CilOpCodes.Endfilter);
            var handler = il.Add(CilOpCodes.Pop);
            il.Add(CilOpCodes.Leave, ret.CreateLabel());
            il.Add(ret);
            body.ExceptionHandlers.Add(new CilExceptionHandler
            {
                HandlerType = CilExceptionHandlerType.Filter,
                TryStart = tryStart.CreateLabel(),
                TryEnd = filter.CreateLabel(),
                FilterStart = filter.CreateLabel(),
                HandlerStart = handler.CreateLabel(),
                HandlerEnd = ret.CreateLabel()
            });
            Assert.Equal(0, CountIssues(method));

            filter.OpCode = CilOpCodes.Nop; // the exception is never popped: endfilter leaves one behind
            handler.OpCode = CilOpCodes.Nop;
            Assert.NotEqual(0, CountIssues(method));
        }

        [Theory]
        [InlineData(true, 0)]
        [InlineData(false, 1)]
        public void NewobjRepair_LeavesValidCodeAlone(bool valid, int expected)
        {
            var module = new ModuleDefinition("x.dll");
            var ctx = ContextFor(module);
            var method = NewMethod(module);
            var factory = module.CorLibTypeFactory;
            var version = new TypeReference(module, factory.CorLibScope, "System", "Version");
            var signature = new TypeDefOrRefSignature(version, false);
            var field = new FieldDefinition(
                "Min", FieldAttributes.Static | FieldAttributes.Public, new FieldSignature(signature));
            method.DeclaringType.Fields.Add(field);
            var il = method.CilMethodBody.Instructions;
            il.Add(CilOpCodes.Newobj, new MemberReference(version, ".ctor", MethodSignature.CreateInstance(factory.Void)));
            il.Add(CilOpCodes.Ldsfld, field);
            if (valid)
            {
                il.Add(CilOpCodes.Call, new MemberReference(
                    version, "op_LessThan",
                    MethodSignature.CreateStatic(factory.Boolean, new TypeSignature[] { signature, signature })));
                il.Add(CilOpCodes.Pop);
            }
            il.Add(CilOpCodes.Ret);
            ctx.VirtualizedMethods = new List<VMMethod>
            {
                new VMMethod(1) { Parent = method, RecompiledBody = method.CilMethodBody }
            };

            Assert.Equal(expected, new Devirtualizer(ctx).RepairNewobjFollowedByStaleStaticFieldRead());
            Assert.Equal(valid ? CilCode.Ldsfld : CilCode.Stsfld, il[1].OpCode.Code);
        }

        [Theory]
        [InlineData("System.Int32", false)]
        [InlineData("System.RuntimeTypeHandle", true)]
        public void ConstantIsAHandleOnlyWhenItsConsumerWantsOne(string parameter, bool expected)
        {
            var module = new ModuleDefinition("x.dll");
            var target = NewMethod(module);
            var dot = parameter.LastIndexOf('.');
            var type = new TypeReference(
                module, module.CorLibTypeFactory.CorLibScope, parameter.Substring(0, dot), parameter.Substring(dot + 1));
            target.Signature.ParameterTypes.Add(new TypeDefOrRefSignature(type, true));
            target.Signature.ParameterTypes.Add(module.CorLibTypeFactory.String);
            target.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            var ctx = ContextFor(module);
            var token = ctx.Module.GetAllTypes().SelectMany(t => t.Methods).Single(m => m.Name == "M").MetadataToken.ToInt32();

            var method = new VMMethod(1);
            VMInstruction Add(VMOpCode op, object operand)
            {
                var instruction = new VMInstruction(op, operand, method.MethodBody.Instructions.Count, 0) { IsResolved = true };
                method.MethodBody.Instructions.Add(instruction);
                return instruction;
            }
            var constant = Add(VMOpCode.Ldc_I4, 0x0100007F);
            Add(VMOpCode.Ldnull, null);
            Add(VMOpCode.Call, token);
            Add(VMOpCode.Ret, null);

            Assert.Equal(expected, MethodRecompiling.IsConsumedAsHandle(ctx, method, constant));
        }

        [Fact]
        public void ResourceDecryption_RejectsRandomOutputAndKeepsRealOutput()
        {
            var random = new Random(1);
            for (var i = 0; i < 3000; i++)
            {
                var noise = new byte[1024];
                random.NextBytes(noise);
                Assert.Null(ResourceDecryption.AcceptPlaintext(noise));
            }

            var plain = new byte[5000];
            random.NextBytes(plain);
            using var packed = new MemoryStream();
            using (var deflate = new System.IO.Compression.DeflateStream(
                       packed, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
                deflate.Write(plain);
            Assert.Equal(plain, ResourceDecryption.AcceptPlaintext(packed.ToArray()));
        }

        // One method record: token, locals, handlers, instruction count, instructions.
        private static byte[] Payload(int token, params byte[] code)
        {
            byte[] Leb(int value) // the "encrypted-leb128" form of a non-negative number
            {
                var bytes = new List<byte>();
                var rest = (uint) value >> 6;
                bytes.Add((byte) ((value & 63) | (rest != 0 ? 128 : 0)));
                while (rest != 0)
                {
                    bytes.Add((byte) ((rest & 127) | (rest > 127 ? 128u : 0u)));
                    rest >>= 7;
                }
                return bytes.ToArray();
            }

            var record = Leb(token).Concat(new byte[] { 0, 0, (byte) code.Length }).Concat(code).ToArray();
            return Leb(1).Concat(new byte[] { 7, 0 }) // operand table: byte 7 has no operand
                .Concat(Leb(0)).Concat(Leb(1)).Concat(Leb(record.Length)).Concat(record).ToArray();
        }

        private DevirtualizationCtx ContextWithResource(Func<int, byte[]> data)
        {
            var module = new ModuleDefinition("x.dll");
            NewMethod(module).CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            var probe = ContextFor(module);
            var token = probe.Module.GetAllTypes().SelectMany(t => t.Methods).Single(m => m.Name == "M").MetadataToken.ToInt32();
            module.Resources.Add(new ManifestResource("r", ManifestResourceAttributes.Public, new AsmResolver.DataSegment(data(token))));
            return ContextFor(module);
        }

        [Fact]
        public void ResourceParser_AcceptsRealRecordsOnly()
        {
            var real = ContextWithResource(token => Payload(token, 7, 7));
            Assert.Equal(1, new ResourceParser().Parse(real).PayloadLayout.MethodCount);

            var wrongToken = ContextWithResource(_ => Payload(0x06FFFFFF, 7, 7));
            Assert.Throws<DevirtualizationException>(() => new ResourceParser().Parse(wrongToken));
        }

        [Fact]
        public void ResourceParser_RejectsOrdinaryResourcesFile()
        {
            using var stream = new MemoryStream();
            using (var writer = new System.Resources.ResourceWriter(stream))
            {
                for (var i = 0; i < 300; i++)
                    writer.AddResource("Message" + i, "Some ordinary text number " + i);
                writer.Generate();
                var bytes = stream.ToArray();
                var ctx = ContextWithResource(_ => bytes);
                Assert.Throws<DevirtualizationException>(() => new ResourceParser().Parse(ctx));
            }
        }

        [Fact]
        public void MissingVmPayload_SkipsOnlyTheVmStages()
        {
            var module = new ModuleDefinition("x.dll");
            var method = NewMethod(module);
            GiveReadableNames(method);
            method.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            var ctx = ContextFor(module);
            var devirtualizer = new Devirtualizer(ctx);
            devirtualizer.Devirtualize();
            devirtualizer.Save();

            var lines = ((ListLogger) ctx.Options.Logger).Lines;
            Assert.Contains("Executed PostDeobfuscation Stage!", lines);
            Assert.DoesNotContain("Executing OpcodeMapping Stage...", lines);
            Assert.False(devirtualizer.OutputWritten, string.Join("\n", lines));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void CleanupOnly_IsWrittenToTheOutput(bool hasBrokenMethod)
        {
            var module = new ModuleDefinition("x.dll");
            var method = NewMethod(module);
            GiveReadableNames(method);
            var il = method.CilMethodBody.Instructions;
            var ret = new CilInstruction(CilOpCodes.Ret);
            il.Add(CilOpCodes.Br, ret.CreateLabel());
            for (var i = 0; i < 20; i++)
                il.Add(CilOpCodes.Nop);
            il.Add(ret);
            if (hasBrokenMethod)
            {
                var broken = new MethodDefinition(
                    "BrokenMethod", MethodAttributes.Static | MethodAttributes.Public,
                    MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
                method.DeclaringType.Methods.Add(broken);
                broken.CilMethodBody = new CilMethodBody { ComputeMaxStackOnBuild = false, MaxStack = 8 };
                broken.CilMethodBody.Instructions.Add(CilOpCodes.Pop);
                broken.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            }

            var ctx = ContextFor(module);
            var devirtualizer = new Devirtualizer(ctx);
            devirtualizer.Devirtualize();
            devirtualizer.Save();

            var log = string.Join("\n", ((ListLogger) ctx.Options.Logger).Lines);
            Assert.True(ctx.CleanedItemCount > 0, log);
            Assert.True(devirtualizer.OutputWritten, log);
            Assert.Contains("Only cleanup was possible", log);
            var written = ModuleDefinition.FromFile(ctx.Options.OutPath).GetAllTypes()
                .SelectMany(t => t.Methods).Single(m => m.Name == "Calculate");
            Assert.True(written.CilMethodBody.Instructions.Count < 22, log);
        }

        [Fact]
        public void DamagedMethodRecord_DoesNotStopTheOthers()
        {
            var ctx = ContextWithResource(token => Payload(token, 7, 7));
            new ResourceParsing().Run(ctx);
            ctx.PatternMatcher = new PatternMatcher();
            var good = ctx.PayloadLayout.Methods[0];
            ctx.PayloadLayout = new Core.Payload.VmPayloadLayout(
                ctx.PayloadBlob, ctx.PayloadLayout.Operands, ctx.PayloadLayout.DefinedOperands,
                ctx.PayloadLayout.Strings,
                new[] { new Core.Payload.VmMethodLayout(0, good.MethodKey, good.Size + 1), good });

            new MethodDisassembling().Run(ctx);

            Assert.NotNull(ctx.VirtualizedMethods[0].DecodeError);
            Assert.Null(ctx.VirtualizedMethods[1].DecodeError);
            Assert.Equal(2, ctx.VirtualizedMethods[1].MethodBody.Instructions.Count);
        }

        [Fact]
        public void Runner_IsNotStartedWithoutPermission()
        {
            var ctx = ContextFor(new ModuleDefinition("x.dll"));
            var output = Path.Combine(_dir, "dump.json");
            File.WriteAllText(output, "old");

            Assert.False(RunnerInvoker.CanExecute(ctx));
            Assert.False(RunnerInvoker.Obtain(ctx, "--necrobit-dump", output, "Test"));
            Assert.Contains(((ListLogger) ctx.Options.Logger).Lines, l => l.Contains("--allow-execution"));
        }

        [Fact]
        public void Evidence_IsUsedOnlyForTheInputItCameFrom()
        {
            var ctx = ContextFor(new ModuleDefinition("x.dll"));
            var output = Path.Combine(_dir, "dump.json");
            File.WriteAllText(output, "{}");
            RunnerInvoker.StampEvidence(ctx, output);
            Assert.True(RunnerInvoker.HasFreshEvidence(ctx, output));

            File.AppendAllText(ctx.Options.FilePath, "another sample under the same name");
            Assert.False(RunnerInvoker.HasFreshEvidence(ctx, output));
        }

        [Fact]
        public void RunProcess_StopsAProcessThatDoesNotEnd()
        {
            var watch = Stopwatch.StartNew();
            var finished = RunnerInvoker.RunProcess(
                new ProcessStartInfo("ping", "-n 60 127.0.0.1"), TimeSpan.FromSeconds(1), out _, out _, out _);
            Assert.False(finished);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20));
        }

        [Fact]
        public void FieldSolver_KeepsOnlyWhatTheValuesProve()
        {
            (List<(bool, int)>, int) Group(int a, int b, int op, int expected) =>
                (new List<(bool, int)> { (true, a), (true, b), (false, op) }, expected);
            var arities = new Dictionary<int, int> { [1] = 2, [2] = 2 };

            // 64 >> 3 looks the same signed and unsigned; -64 does not.
            var groups = new List<(List<(bool, int)>, int)> { Group(7, 5, 1, 2), Group(64, 3, 2, 8), Group(9, 4, 1, 5) };
            var open = OpcodeMapping.FindSemantics(groups, arities, out var complete);
            Assert.True(complete);
            Assert.All(open, s => Assert.Equal(VMOpCode.Sub, s[1]));
            Assert.Contains(open, s => s[2] == VMOpCode.Shr);
            Assert.Contains(open, s => s[2] == VMOpCode.Shr_Un);

            groups.Add(Group(-64, 3, 2, (int) (unchecked((uint) -64) >> 3)));
            var solved = Assert.Single(OpcodeMapping.FindSemantics(groups, arities, out _));
            Assert.Equal(VMOpCode.Shr_Un, solved[2]);
        }

        [Fact]
        public void KeyedDecoder_IsFoundFromTheCallShape()
        {
            var module = new ModuleDefinition("x.dll");
            var user = NewMethod(module);
            var factory = module.CorLibTypeFactory;
            var type = user.DeclaringType;
            var singleton = new FieldDefinition("S", FieldAttributes.Static, new FieldSignature(factory.Object));
            var key = new FieldDefinition("K", FieldAttributes.Public, new FieldSignature(factory.Int32));
            type.Fields.Add(singleton);
            type.Fields.Add(key);
            var decoder = new MethodDefinition(
                "D", MethodAttributes.Static, MethodSignature.CreateStatic(factory.String, new TypeSignature[] { factory.Int32 }));
            type.Methods.Add(decoder);
            decoder.CilMethodBody = new CilMethodBody();
            decoder.CilMethodBody.Instructions.Add(CilOpCodes.Ldnull);
            decoder.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            var il = user.CilMethodBody.Instructions;
            il.Add(CilOpCodes.Ldc_I4, 1234);
            il.Add(CilOpCodes.Ldsfld, singleton);
            il.Add(CilOpCodes.Ldfld, key);
            il.Add(CilOpCodes.Xor);
            il.Add(CilOpCodes.Call, decoder);
            il.Add(CilOpCodes.Pop);
            il.Add(CilOpCodes.Ret);

            var methods = ContextFor(module).Module.GetAllTypes().SelectMany(t => t.Methods).ToList();
            Assert.True(StringDecryption.TryFindKeyedDecoder(methods, out var foundSingleton, out var foundDecoder));
            Assert.Equal(methods.Single(m => m.Name == "D").MetadataToken.ToUInt32(), foundDecoder);
            Assert.Equal(0x04u, foundSingleton >> 24);
        }

        [Fact]
        public void UnresolvableReferences_ResolveToNullInsteadOfThrowing()
        {
            var module = new ModuleDefinition("x.dll");
            var missing = new TypeReference(module, new AssemblyReference("NoSuchAssembly", new Version(1, 0)), "A", "B");
            Assert.Null(missing.Resolve());
            Assert.Null(((ITypeDescriptor) missing).Resolve());
            Assert.False(missing.IsValueTypeOrDefault());
            Assert.NotNull(((ITypeDescriptor) missing).ToTypeSignature());
        }
    }
}
