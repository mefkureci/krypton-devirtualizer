using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using Krypton.Core;
using Krypton.Core.Architecture;
using Krypton.Core.Payload;
using Krypton.Core.PatternMatching;
using Krypton.Pipeline.Services;
using Krypton.Pipeline.Stages;
using Xunit;

namespace Krypton.Tests
{
    public sealed class SolveWhatIsPossibleTests : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("krypton-solve").FullName;
        private readonly ListLogger _log = new ListLogger();
        private readonly byte[] _operands = new byte[256];
        private DevirtualizationCtx _ctx;
        private Dictionary<VMOpCode, int> _bytes;

        public void Dispose() => Directory.Delete(_dir, true);

        // Every seed gives the opcodes other bytes, as every protected file does.
        private void Start(int seed)
        {
            var module = new ModuleDefinition("x.dll");
            var type = new TypeDefinition("N", "T", TypeAttributes.Public, module.CorLibTypeFactory.Object.Type);
            module.TopLevelTypes.Add(type);
            var corLib = module.CorLibTypeFactory;
            var scope = corLib.CorLibScope;
            void Method(string name, bool callsVm, MethodSignature signature)
            {
                var method = new MethodDefinition(name, MethodAttributes.Static | MethodAttributes.Public, signature);
                type.Methods.Add(method);
                method.CilMethodBody = new CilMethodBody { ComputeMaxStackOnBuild = false };
                if (callsVm)
                    method.CilMethodBody.Instructions.Add(CilOpCodes.Call, method);
                method.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            }

            var strings = new SzArrayTypeSignature(corLib.String);
            var bytes = new SzArrayTypeSignature(corLib.Byte);
            Method("Strings", true, MethodSignature.CreateStatic(strings));
            Method("Stub", false, MethodSignature.CreateStatic(strings));
            Method("Rest", true, MethodSignature.CreateStatic(corLib.Void, new TypeSignature[] { bytes }));
            Method("Use", true, MethodSignature.CreateStatic(corLib.Void, new TypeSignature[] { bytes, corLib.Int32, corLib.Int32 }));
            Method("Number", true, MethodSignature.CreateStatic(corLib.Void, new TypeSignature[] { corLib.Int32 }));
            Method("Chars", true, MethodSignature.CreateStatic(new SzArrayTypeSignature(corLib.Char)));
            type.Fields.Add(new FieldDefinition("Data", FieldAttributes.Static, new FieldSignature(corLib.Int64)));

            var user = new MethodDefinition("User", MethodAttributes.Static, MethodSignature.CreateStatic(corLib.Void));
            type.Methods.Add(user);
            user.CilMethodBody = new CilMethodBody { ComputeMaxStackOnBuild = false };
            var helpers = new TypeReference(module, scope, "System.Runtime.CompilerServices", "RuntimeHelpers");
            var array = new TypeDefOrRefSignature(new TypeReference(module, scope, "System", "Array"), false);
            var handle = new TypeDefOrRefSignature(new TypeReference(module, scope, "System", "RuntimeFieldHandle"), true);
            user.CilMethodBody.Instructions.Add(CilOpCodes.Call, new MemberReference(
                helpers, "InitializeArray", MethodSignature.CreateStatic(corLib.Void, new TypeSignature[] { array, handle })));
            user.CilMethodBody.Instructions.Add(CilOpCodes.Ldstr, "text"); // user string 1
            user.CilMethodBody.Instructions.Add(CilOpCodes.Newarr, corLib.String.Type);
            user.CilMethodBody.Instructions.Add(CilOpCodes.Newarr, corLib.Char.Type);
            user.CilMethodBody.Instructions.Add(CilOpCodes.Ret);

            var path = Path.Combine(_dir, seed + ".dll");
            module.Write(path);
            _ctx = new DevirtualizationCtx(new DevirtualizationOptions(path, _log))
            {
                VirtualizedMethods = new List<VMMethod>(),
                PatternMatcher = new PatternMatcher(),
                OpcodeConfidence = new Dictionary<int, OpcodeMappingConfidence>()
            };
            _ctx.Options.AllowExecution = false;

            var random = new Random(seed);
            var free = Enumerable.Range(0, 256).OrderBy(_ => random.Next()).ToList();
            _bytes = VMOpCodeCatalog.CandidateUniverse.Select((op, i) => (op, i)).ToDictionary(p => p.op, p => free[p.i]);
            foreach (var pair in _bytes)
                _operands[pair.Value] = (byte) Enumerable.Range(0, 6).First(t => VMOpCodeCatalog.Get(pair.Key).SupportsOperandType((byte) t));
            _operands[_bytes[VMOpCode.Leave]] = 1;
            _ctx.PayloadLayout = new VmPayloadLayout(null, _operands, null, null, null);
        }

        private int Token(string name)
        {
            var types = _ctx.Module.GetAllTypes().ToList();
            return (types.SelectMany(t => t.Methods).FirstOrDefault(m => m.Name == name)?.MetadataToken ??
                    types.SelectMany(t => t.Fields).FirstOrDefault(f => f.Name == name)?.MetadataToken ??
                    _ctx.Module.GetImportedMemberReferences().FirstOrDefault(m => m.Name == name)?.MetadataToken ??
                    _ctx.Module.GetImportedTypeReferences().Single(t => t.Name == name).MetadataToken).ToInt32();
        }

        private VMMethod Add(string parent, params (VMOpCode Op, object Operand)[] code)
        {
            var method = new VMMethod(_ctx.VirtualizedMethods.Count + 1)
            {
                Parent = _ctx.Module.GetAllTypes().SelectMany(t => t.Methods).Single(m => m.Name == parent)
            };
            foreach (var (op, operand) in code)
                method.MethodBody.Instructions.Add(new VMInstruction(
                    op, operand, method.MethodBody.Instructions.Count, _bytes[op]) { IsResolved = true });
            _ctx.VirtualizedMethods.Add(method);
            return method;
        }

        // What the earlier stages believe. Nop and Shl stand for a wrong answer.
        private void Believe(VMOpCode real, VMOpCode believed, double confidence = 0.9)
        {
            _ctx.PatternMatcher.SetOpCodeValue(believed, _bytes[real]);
            _ctx.OpcodeConfidence[_bytes[real]] = new OpcodeMappingConfidence(believed, confidence, "test");
            foreach (var instruction in _ctx.VirtualizedMethods.SelectMany(m => m.MethodBody.Instructions))
                if (instruction.VmByte == _bytes[real])
                    instruction.OpCode = believed;
        }

        private VMOpCode Mapped(VMOpCode real) => _ctx.PatternMatcher.GetOpCodeValue(_bytes[real]);

        private (VMOpCode, object)[] StringArray(params int[] indices)
        {
            var code = new List<(VMOpCode, object)> { (VMOpCode.Ldc_I4, 4), (VMOpCode.Newarr, Token("String")) };
            foreach (var index in indices)
                code.AddRange(new (VMOpCode, object)[]
                {
                    (VMOpCode.Dup, null), (VMOpCode.Ldc_I4, index), (VMOpCode.Ldstr, 1), (VMOpCode.Stelem_Ref, null)
                });
            code.Add((VMOpCode.Ret, null));
            return code.ToArray();
        }

        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        public void ListedArray_IsReadWhateverTheBytesAre(int seed)
        {
            Start(seed);
            Add("Strings", StringArray(0, 1, 2, 3));
            Believe(VMOpCode.Newarr, VMOpCode.Ldtoken);
            Believe(VMOpCode.Dup, VMOpCode.Nop);
            Believe(VMOpCode.Stelem_Ref, VMOpCode.Shl);

            ArrayIdiomAnchoring.ApplyInitializers(_ctx);

            foreach (var op in new[] { VMOpCode.Ldc_I4, VMOpCode.Newarr, VMOpCode.Dup, VMOpCode.Stelem_Ref })
                Assert.True(op == Mapped(op), $"{op} is {Mapped(op)}\n{_log}");
        }

        [Theory]
        [InlineData(5)]
        [InlineData(6)]
        public void ArrayFilledByTheRuntime_IsReadWhateverTheBytesAre(int seed)
        {
            Start(seed);
            Add("Chars", (VMOpCode.Ldc_I4, 4), (VMOpCode.Newarr, Token("Char")), (VMOpCode.Dup, null),
                (VMOpCode.Ldtoken, Token("Data")), (VMOpCode.Call, Token("InitializeArray")), (VMOpCode.Ret, null));
            Believe(VMOpCode.Newarr, VMOpCode.Ldtoken);

            ArrayIdiomAnchoring.ApplyInitializers(_ctx);

            foreach (var op in new[] { VMOpCode.Ldc_I4, VMOpCode.Newarr, VMOpCode.Dup, VMOpCode.Ldtoken })
                Assert.True(op == Mapped(op), $"{op} is {Mapped(op)}\n{_log}");
        }

        [Fact]
        public void IndicesThatDontCountUp_AreNotAnArray()
        {
            Start(7);
            Add("Strings", StringArray(0, 2, 1, 3));
            Assert.Empty(ArrayIdiomAnchoring.FindInitializers(_ctx));
        }

        [Fact]
        public void OneContradictionInTheFile_RefusesTheIdiom()
        {
            Start(8);
            Add("Strings", StringArray(0, 1, 2, 3));
            // Nothing is on the stack here, so this byte can't be dup.
            Add("User", (VMOpCode.Dup, null), (VMOpCode.Ret, null));

            Assert.Empty(ArrayIdiomAnchoring.ApplyInitializers(_ctx));
            Assert.Contains("not used", _log.ToString());
        }

        [Fact]
        public void MeasuredBytes_AreNotOverwritten()
        {
            Start(9);
            Add("Strings", StringArray(0, 1, 2, 3));
            Believe(VMOpCode.Dup, VMOpCode.Pop);
            _ctx.OpcodeConfidence[_bytes[VMOpCode.Dup]] = new OpcodeMappingConfidence(VMOpCode.Pop, 1.0, "env-override");

            Assert.Empty(ArrayIdiomAnchoring.ApplyInitializers(_ctx));
            Assert.Equal(VMOpCode.Pop, Mapped(VMOpCode.Dup));
        }

        private void AddLengths(bool withOtherUse)
        {
            for (var i = 0; i < 3; i++)
                Add("Rest", (VMOpCode.Ldarg, 0), (VMOpCode.Ldc_I4, 16), (VMOpCode.Ldarg, 0), (VMOpCode.Ldlen, null),
                    (VMOpCode.Conv_I4, null), (VMOpCode.Ldc_I4, 16), (VMOpCode.Sub, null),
                    (VMOpCode.Call, Token("Use")), (VMOpCode.Ret, null));
            if (withOtherUse)
                Add("User", (VMOpCode.Ldc_I4, 1), (VMOpCode.Ldlen, null), (VMOpCode.Call, Token("Number")), (VMOpCode.Ret, null));
            foreach (var op in new[] { VMOpCode.Ldarg, VMOpCode.Ldc_I4, VMOpCode.Call, VMOpCode.Ret })
                Believe(op, op, 0.99);
            Believe(VMOpCode.Ldlen, VMOpCode.EndFinally);
            Believe(VMOpCode.Conv_I4, VMOpCode.EndFinally);
            Believe(VMOpCode.Sub, VMOpCode.Shl);
        }

        [Fact]
        public void ArrayLength_IsRead_AndTheRestOfABufferIsAGuess()
        {
            Start(10);
            AddLengths(withOtherUse: false);
            ArrayIdiomAnchoring.ApplyLengths(_ctx);

            Assert.True(Mapped(VMOpCode.Ldlen) == VMOpCode.Ldlen, _log.ToString());
            Assert.Equal(VMOpCode.Conv_I4, Mapped(VMOpCode.Conv_I4));
            Assert.Equal(VMOpCode.Sub, Mapped(VMOpCode.Sub));

            new MethodRecompiling().Run(_ctx);
            new MethodReplacing().Run(_ctx);
            Assert.All(_ctx.VirtualizedMethods, m => Assert.True(m.Status == VMMethodStatus.Guessed, m.StatusReason));
            Assert.Contains(VMOpCode.Add, _ctx.OpcodeAlternatives[_bytes[VMOpCode.Sub]]);
        }

        [Fact]
        public void AByteAlsoUsedWithoutAnArray_IsNotTheLength()
        {
            Start(11);
            AddLengths(withOtherUse: true);
            Assert.Empty(ArrayIdiomAnchoring.ApplyLengths(_ctx));
        }

        [Fact]
        public void EveryMethodIsDecidedOnItsOwn()
        {
            Start(12);
            var good = Add("Strings", StringArray(0, 1, 2, 3));
            // The stack count is right in both, only the types show that they are wrong.
            var wrong = new (VMOpCode, object)[] { (VMOpCode.Ldc_I4, 5), (VMOpCode.Ret, null) };
            var usable = Add("Chars", wrong);
            var stub = Add("Stub", wrong);
            var unknown = Add("User", (VMOpCode.Throw, null));
            unknown.MethodBody.Instructions[0].IsResolved = false;
            foreach (var op in good.MethodBody.Instructions.Select(i => i.OpCode).Distinct().ToList())
                Believe(op, op, 0.99);
            var protectedBody = usable.Parent.CilMethodBody;

            new MethodRecompiling().Run(_ctx);
            new MethodReplacing().Run(_ctx);

            Assert.True(good.Status == VMMethodStatus.Solved, good.StatusReason);
            Assert.Same(good.RecompiledBody, good.Parent.CilMethodBody);

            Assert.Equal(VMMethodStatus.Unsolved, usable.Status);
            Assert.True(usable.KeepsProtectedBody);
            Assert.Same(protectedBody, usable.Parent.CilMethodBody);

            Assert.Equal(VMMethodStatus.Unsolved, stub.Status);
            Assert.False(stub.KeepsProtectedBody);
            Assert.Same(stub.RecompiledBody, stub.Parent.CilMethodBody);

            Assert.Contains("unknown", unknown.StatusReason);
            Assert.True(OutputEligibilityService.Evaluate(_ctx).ShouldWriteOutput);
            Assert.Equal("4 total, 1 solved, 0 solved with a guess, 3 not solved",
                DevirtualizationReportService.FormatSummary(_ctx));
        }

        [Fact]
        public void ALocalOfUnknownType_DoesntRefuteAnything()
        {
            Start(13);
            var method = Add("User", (VMOpCode.Ldc_I4, 1), (VMOpCode.Stloc, 0), (VMOpCode.Ret, null));
            method.MethodBody.Locals.Add(_ctx.Module.CorLibTypeFactory.Object);
            var mapping = method.MethodBody.Instructions.ToDictionary(i => i.VmByte, i => i.OpCode);
            Assert.True(TypedStackConstraint.IsTypeConsistent(_ctx, method, mapping, out var reason, out _), reason);
        }

        private sealed class ListLogger : ILogger
        {
            private readonly List<string> _lines = new List<string>();
            public void Success(string message) => _lines.Add(message);
            public void Warning(string message) => _lines.Add(message);
            public void Error(string message) => _lines.Add(message);
            public void Info(string message) => _lines.Add(message);
            public void InfoStr(string message, string message2) => _lines.Add(message + message2);
            public override string ToString() => string.Join("\n", _lines);
        }
    }
}
