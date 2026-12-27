using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using Krypton.Core;
using Krypton.Pipeline;
using Krypton.Pipeline.Stages;
using Xunit;

namespace Krypton.Tests
{
    // Builds a small program protected the way NecroBit does it: the methods in the file are
    // stubs and the code is in a table that the static constructor fills. Main only returns
    // Expected if every body, number, override and reference in the output is right.
    public sealed class RunnableOutputTests : IDisposable
    {
        private const int Expected = 104;
        private const string VirtualName = "\u00e9\u00e8\u00ea\u00eb";

        // ldc.i4.s 42; ret
        private static readonly byte[] TinyCode = { 0x1F, 42, 0x2A };
        // ldsfld Single; ldfld Number (7); ldc.i4.s 43; add; stloc.0; ldloc.0; ret
        private static byte[] LargeCode(uint single, uint number) => new byte[] { 0x7E }
            .Concat(BitConverter.GetBytes(single)).Append((byte) 0x7B).Concat(BitConverter.GetBytes(number))
            .Concat(new byte[] { 0x1F, 43, 0x58, 0x0A, 0x06, 0x2A }).ToArray();

        private readonly string _directory = Directory.CreateTempSubdirectory("krypton-run-").FullName;
        private readonly List<string> _log = new List<string>();

        public void Dispose()
        {
            try { Directory.Delete(_directory, true); }
            catch (IOException) { }
        }

        [WindowsFact]
        public void TheOutputRuns_WhenTheRunnerCapturesTheTarget()
        {
            Assert.True(RunnerInvoker.FindExecutable() != null, "Krypton.Runner.exe not found, run build-all.ps1 first");
            var target = CreateProtectedTarget(out _);
            Assert.NotEqual(Expected, Run(target));
            // The mark that browsers put on a downloaded file. .NET Framework refuses to load it by default.
            File.WriteAllText(target + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");

            var output = Devirtualize(target, allowExecution: true);

            Assert.DoesNotContain(_log, line => line.Contains("/err]"));
            Assert.Equal(Expected, Run(output));
            CheckBodies(output);
        }

        [Fact]
        public void TheOutputIsWhole_WithCapturesFromAnotherMachine()
        {
            var target = CreateProtectedTarget(out var tokens);
            var options = new DevirtualizationOptions(target, new ListLogger(_log));
            // try { nop; leave.s next } next: ldc.i4.s 42; ret; finally { endfinally }
            var withFinally = new byte[] { 0x00, 0xDE, 0, 0x1F, 42, 0x2A, 0xDC };
            object Body(string name, byte[] code) => new
            {
                Token = "0x" + tokens[name].ToString("X8"), Length = code.Length, Base64 = Convert.ToBase64String(code),
                // The values in the file's header, which are those of the stub
                MaxStackSize = 1, InitLocals = true,
                LocalSignatureToken = name == "Large" ? "0x11000001" : "0x00000000",
                Eh = name == "Tiny"
                    ? new[] { new { Flags = "Finally", TryOffset = 0, TryLength = 3, HandlerOffset = 6, HandlerLength = 1 } }
                    : null
            };
            File.WriteAllText(options.GetCapturePath("necrobit-dump.json"), JsonSerializer.Serialize(
                new { Methods = new[] { Body("Tiny", withFinally), Body("Large", LargeCode(tokens["Single"], tokens["Number"])) } }));
            File.WriteAllText(options.GetCapturePath("opcode-truth-fields.json"), JsonSerializer.Serialize(
                new { Fields = new[] { new { Token = "0x" + tokens["Number"].ToString("X8"), Value = "7" } } }));

            var output = Devirtualize(target, allowExecution: false);

            CheckBodies(output);
            // The handler ends where the code ends
            Assert.Single(ModuleDefinition.FromFile(output).GetAllTypes().SelectMany(t => t.Methods)
                .Single(m => m.Name == "Tiny").CilMethodBody.ExceptionHandlers);
        }

        [Fact]
        public void ANumberThatOtherCodeChanges_IsNotInlined()
        {
            var module = ModuleDefinition.FromFile(CreateProtectedTarget(out var tokens));
            var number = module.GetAllTypes().SelectMany(t => t.Fields).Single(f => f.Name == "Number");
            var main = module.ManagedEntryPointMethod.CilMethodBody.Instructions;
            main.Insert(0, CilOpCodes.Ldsfld, number.DeclaringType.Fields.Single(f => f.IsStatic));
            main.Insert(1, CilOpCodes.Ldc_I4_0);
            main.Insert(2, CilOpCodes.Stfld, number);

            var values = new Dictionary<uint, int> { [tokens["Number"]] = 7 };
            Assert.Equal(0, ProtectionDetachment.InlineConstants(module, values));
            main[2].ReplaceWithNop();
            main.Insert(3, CilOpCodes.Pop);
            main[0].ReplaceWithNop();
            main[1].ReplaceWith(CilOpCodes.Ldsfld, number.DeclaringType.Fields.Single(f => f.IsStatic));
            main[2].ReplaceWith(CilOpCodes.Ldfld, number);
            Assert.Equal(1, ProtectionDetachment.InlineConstants(module, values));
        }

        [Fact]
        public void ANestedType_IsAReferenceInItsOuterType()
        {
            var module = new ModuleDefinition("x.dll", KnownCorLibs.MsCorLib_v4_0_0_0);
            foreach (var name in new[] { "A.B.Outer+Inner", "A.B.Outer/Inner" })
            {
                var reference = HiddenCallRecovery.BuildTypeReference(module, name, _ => module);
                Assert.Equal("Inner", reference.Name);
                var outer = Assert.IsType<TypeReference>(reference.Scope);
                Assert.Equal("Outer", outer.Name);
                Assert.Equal("A.B", outer.Namespace);
            }
        }

        [Theory]
        [InlineData(1, 0)]
        [InlineData(2, 1)]
        public void OnlyATypeWithSeveralDebuggerChecks_LosesItsExitMethod(int checks, int expected)
        {
            var module = new ModuleDefinition("x.dll", KnownCorLibs.MsCorLib_v4_0_0_0);
            var type = new TypeDefinition("N", "Guard", TypeAttributes.Class, module.CorLibTypeFactory.Object.Type);
            module.TopLevelTypes.Add(type);
            var native = new ModuleReference("kernel32.dll");
            module.ModuleReferences.Add(native);
            foreach (var name in new[] { "IsDebuggerPresent", "CheckRemoteDebuggerPresent" }.Take(checks))
            {
                type.Methods.Add(new MethodDefinition(name, MethodAttributes.Static | MethodAttributes.PInvokeImpl,
                    MethodSignature.CreateStatic(module.CorLibTypeFactory.Boolean))
                {
                    ImplementationMap = new ImplementationMap(native, name, ImplementationMapAttributes.CallConvWinapi)
                });
            }

            var exit = AddMethod(type, "Die", module.CorLibTypeFactory.Void, c =>
            {
                c.Add(CilOpCodes.Ldc_I4_M1);
                c.Add(CilOpCodes.Call, new MemberReference(
                    new TypeReference(module, module.CorLibTypeFactory.CorLibScope, "System", "Environment"), "Exit",
                    MethodSignature.CreateStatic(module.CorLibTypeFactory.Void, Of(module.CorLibTypeFactory.Int32))));
                c.Add(CilOpCodes.Ret);
            });

            Assert.Equal(expected, ProtectionDetachment.RemoveSelfDestruct(module).Count);
            Assert.Equal(expected == 1 ? 1 : 3, exit.CilMethodBody.Instructions.Count);
        }

        private string Devirtualize(string target, bool allowExecution)
        {
            var options = new DevirtualizationOptions(target, new ListLogger(_log)) { AllowExecution = allowExecution };
            var devirtualizer = new Devirtualizer(new DevirtualizationCtx(options));
            devirtualizer.Devirtualize();
            devirtualizer.Save();
            Assert.True(devirtualizer.OutputWritten, string.Join("\n", _log));
            return options.OutPath;
        }

        private void CheckBodies(string path)
        {
            var log = string.Join("\n", _log);
            var module = ModuleDefinition.FromFile(path);
            MethodDefinition Find(string name) =>
                module.GetAllTypes().SelectMany(t => t.Methods).Single(m => m.Name == name);

            Assert.True(Find("Tiny").CilMethodBody.Instructions.Any(i => i.IsLdcI4() && i.GetLdcI4Constant() == 42), log);
            Assert.True(Find("Large").CilMethodBody.Instructions.Any(i => i.IsLdcI4() && i.GetLdcI4Constant() == 7), log);
            Assert.Single(Find("Large").CilMethodBody.LocalVariables);
            Assert.Equal(2, Find("Large").CilMethodBody.MaxStack);
            Assert.DoesNotContain(Find("Large").CilMethodBody.Instructions, i => i.OpCode.Code == CilCode.Ldfld);

            Assert.True(Find("Dispose").CilMethodBody.Instructions.Count == 3, log);

            var overriding = module.GetAllTypes().Single(t => t.Name == "Derived").Methods.Single(m => m.IsVirtual);
            var overridden = module.GetAllTypes().Single(t => t.Name == "Shape").Methods.Single(m => m.IsVirtual);
            Assert.NotEqual(VirtualName, overriding.Name);
            Assert.Equal(overridden.Name, overriding.Name);
        }

        private static int Run(string path)
        {
            using var process = Process.Start(new ProcessStartInfo(path) { UseShellExecute = false });
            Assert.True(process.WaitForExit(30_000), "it doesn't end");
            return process.ExitCode;
        }

        private static TypeSignature[] Of(params TypeSignature[] types) => types;

        private static MethodDefinition AddMethod(
            TypeDefinition type, string name, TypeSignature returns, Action<CilInstructionCollection> write,
            MethodAttributes attributes = MethodAttributes.Static | MethodAttributes.Public)
        {
            var signature = (attributes & MethodAttributes.Static) != 0
                ? MethodSignature.CreateStatic(returns)
                : MethodSignature.CreateInstance(returns);
            var method = new MethodDefinition(name, attributes, signature);
            type.Methods.Add(method);
            if (write != null)
            {
                method.CilMethodBody = new CilMethodBody();
                write(method.CilMethodBody.Instructions);
            }
            return method;
        }

        private string CreateProtectedTarget(out Dictionary<string, uint> tokens)
        {
            var path = Path.Combine(_directory, "target.exe");
            // The table has addresses, and they are known only once the file is laid out.
            Write(path, 0, 0, new byte[16]);
            var first = ModuleDefinition.FromFile(path);
            var methods = first.GetAllTypes().SelectMany(t => t.Methods).ToList();
            uint Rva(string name) => methods.Single(m => m.Name == name).MethodBody.Address.Rva;
            var fields = first.GetAllTypes().SelectMany(t => t.Fields)
                .ToDictionary(f => f.Name.ToString(), f => f.MetadataToken.ToUInt32());
            Write(path, Rva("Tiny") + 1, Rva("Large") + 12, LargeCode(fields["Single"], fields["Number"]));

            var final = ModuleDefinition.FromFile(path);
            tokens = final.GetAllTypes().SelectMany(t => t.Methods).Where(m => m.Name == "Tiny" || m.Name == "Large")
                .ToDictionary(m => m.Name.ToString(), m => m.MetadataToken.ToUInt32());
            tokens["Number"] = fields["Number"];
            tokens["Single"] = fields["Single"];

            var keep = Environment.GetEnvironmentVariable("KRYPTON_TEST_KEEP");
            if (!string.IsNullOrEmpty(keep))
                File.Copy(path, Path.Combine(keep, "target.exe"), true);
            return path;
        }

        private static void Write(string path, long tinyOffset, long largeOffset, byte[] largeCode)
        {
            var assembly = new AssemblyDefinition("target", new Version(1, 0, 0, 0));
            var module = new ModuleDefinition("target.exe", KnownCorLibs.MsCorLib_v4_0_0_0);
            assembly.Modules.Add(module);
            var lib = module.CorLibTypeFactory;
            var scope = lib.CorLibScope;
            const MethodAttributes ctorFlags = MethodAttributes.Public | MethodAttributes.HideBySig |
                                               MethodAttributes.SpecialName | MethodAttributes.RuntimeSpecialName;
            TypeReference Type(string ns, string name) => new TypeReference(module, scope, ns, name);
            TypeSignature Class(ITypeDefOrRef type) => new TypeDefOrRefSignature(type, false);
            TypeDefinition Define(string name, ITypeDefOrRef parent, TypeAttributes flags = 0)
            {
                var type = new TypeDefinition("App", name, TypeAttributes.Public | flags, parent);
                module.TopLevelTypes.Add(type);
                return type;
            }
            var objectCtor = new MemberReference(lib.Object.Type, ".ctor", MethodSignature.CreateInstance(lib.Void));
            MethodDefinition Ctor(TypeDefinition type, IMethodDescriptor parent) =>
                AddMethod(type, ".ctor", lib.Void, c =>
                {
                    c.Add(CilOpCodes.Ldarg_0);
                    c.Add(CilOpCodes.Call, parent);
                    c.Add(CilOpCodes.Ret);
                }, ctorFlags);

            // The object whose numbers decide the jumps
            var state = Define("<Module>{11111111-2222-3333-4444-555555555555}", lib.Object.Type);
            var stateCtor = Ctor(state, objectCtor);
            var single = new FieldDefinition("Single", FieldAttributes.Public | FieldAttributes.Static, Class(state));
            var number = new FieldDefinition("Number", FieldAttributes.Public, lib.Int32);
            state.Fields.Add(single);
            state.Fields.Add(number);
            AddMethod(state, ".cctor", lib.Void, c =>
            {
                c.Add(CilOpCodes.Newobj, stateCtor);
                c.Add(CilOpCodes.Stsfld, single);
                c.Add(CilOpCodes.Ldsfld, single);
                c.Add(CilOpCodes.Ldc_I4_7);
                c.Add(CilOpCodes.Stfld, number);
                c.Add(CilOpCodes.Ret);
            }, ctorFlags | MethodAttributes.Static);

            const MethodAttributes virtualFlags = MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.HideBySig;
            var shape = Define("Shape", lib.Object.Type, TypeAttributes.Abstract);
            var shapeCtor = Ctor(shape, objectCtor);
            var shapeValue = AddMethod(shape, VirtualName, lib.Int32, null,
                virtualFlags | MethodAttributes.Abstract | MethodAttributes.NewSlot);
            var derived = Define("Derived", shape);
            var derivedCtor = Ctor(derived, shapeCtor);
            AddMethod(derived, VirtualName, lib.Int32, c =>
            {
                c.Add(CilOpCodes.Ldc_I4_5);
                c.Add(CilOpCodes.Ret);
            }, virtualFlags);

            var generic = Define("Holder`1", lib.Object.Type);
            generic.GenericParameters.Add(new GenericParameter("T"));
            AddMethod(generic, "\u00fc\u00fb\u00f9", lib.Int32, c =>
            {
                c.Add(CilOpCodes.Ldc_I4_3);
                c.Add(CilOpCodes.Ret);
            });
            var genericCall = new MemberReference(
                new TypeSpecification(new GenericInstanceTypeSignature(generic, false, Of(lib.String))),
                "\u00fc\u00fb\u00f9", MethodSignature.CreateStatic(lib.Int32));

            // Its static constructor makes it look like a part of the protection, and only the
            // framework calls its override, like Dispose of a form.
            var stream = Type("System.IO", "Stream");
            var memoryStream = Type("System.IO", "MemoryStream");
            var closing = Define("Closing", memoryStream);
            var closed = new FieldDefinition("Closed", FieldAttributes.Public | FieldAttributes.Static, lib.Int32);
            closing.Fields.Add(closed);
            var closingCtor = Ctor(closing,
                new MemberReference(memoryStream, ".ctor", MethodSignature.CreateInstance(lib.Void)));
            AddMethod(closing, ".cctor", lib.Void, c =>
            {
                c.Add(CilOpCodes.Call, new MemberReference(Type("System.Runtime.CompilerServices", "RuntimeHelpers"),
                    "get_OffsetToStringData", MethodSignature.CreateStatic(lib.Int32)));
                c.Add(CilOpCodes.Pop);
                c.Add(CilOpCodes.Newobj, stateCtor);
                c.Add(CilOpCodes.Pop);
                c.Add(CilOpCodes.Ret);
            }, ctorFlags | MethodAttributes.Static);
            var dispose = new MethodDefinition("Dispose", MethodAttributes.Family | MethodAttributes.Virtual |
                MethodAttributes.HideBySig, MethodSignature.CreateInstance(lib.Void, Of(lib.Boolean)));
            dispose.CilMethodBody = new CilMethodBody();
            dispose.CilMethodBody.Instructions.Add(CilOpCodes.Ldc_I4_4);
            dispose.CilMethodBody.Instructions.Add(CilOpCodes.Stsfld, closed);
            dispose.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
            closing.Methods.Add(dispose);

            var program = Define("Program", lib.Object.Type);
            var tiny = AddMethod(program, "Tiny", lib.Int32, c =>
            {
                c.Add(CilOpCodes.Ldc_I4_0);
                c.Add(CilOpCodes.Ret);
            });
            var fat = AddMethod(program, "Large", lib.Int32, c =>
            {
                c.Add(CilOpCodes.Ldc_I4_0);
                c.Add(CilOpCodes.Ret);
            });
            fat.CilMethodBody.LocalVariables.Add(new CilLocalVariable(lib.Int32));

            var hashtable = Type("System.Collections", "Hashtable");
            // Reactor declares it as an object
            var table = new FieldDefinition("Bodies", FieldAttributes.Public | FieldAttributes.Static, lib.Object);
            program.Fields.Add(table);
            var systemType = Type("System", "Type");
            var systemModule = Type("System.Reflection", "Module");
            AddMethod(program, ".cctor", lib.Void, c =>
            {
                c.Add(CilOpCodes.Newobj, new MemberReference(hashtable, ".ctor", MethodSignature.CreateInstance(lib.Void)));
                c.Add(CilOpCodes.Stsfld, table);
                foreach (var (offset, code) in new[] { (tinyOffset, TinyCode), (largeOffset, largeCode) })
                {
                    c.Add(CilOpCodes.Ldsfld, table);
                    c.Add(CilOpCodes.Ldtoken, program);
                    c.Add(CilOpCodes.Call, new MemberReference(systemType, "GetTypeFromHandle", MethodSignature.CreateStatic(
                        Class(systemType), Of(new TypeDefOrRefSignature(Type("System", "RuntimeTypeHandle"), true)))));
                    c.Add(CilOpCodes.Callvirt, new MemberReference(systemType, "get_Module",
                        MethodSignature.CreateInstance(Class(systemModule))));
                    c.Add(CilOpCodes.Call, new MemberReference(Type("System.Runtime.InteropServices", "Marshal"),
                        "GetHINSTANCE", MethodSignature.CreateStatic(lib.IntPtr, Of(Class(systemModule)))));
                    c.Add(CilOpCodes.Call, new MemberReference(Type("System", "IntPtr"), "op_Explicit",
                        MethodSignature.CreateStatic(lib.Int64, Of(lib.IntPtr))));
                    c.Add(CilOpCodes.Ldc_I8, offset);
                    c.Add(CilOpCodes.Add);
                    c.Add(CilOpCodes.Box, lib.Int64.Type);
                    c.Add(CilOpCodes.Ldc_I4, code.Length);
                    c.Add(CilOpCodes.Newarr, lib.Byte.Type);
                    for (var i = 0; i < code.Length; i++)
                    {
                        c.Add(CilOpCodes.Dup);
                        c.Add(CilOpCodes.Ldc_I4, i);
                        c.Add(CilOpCodes.Ldc_I4, (int) code[i]);
                        c.Add(CilOpCodes.Stelem_I1);
                    }
                    c.Add(CilOpCodes.Callvirt, new MemberReference(hashtable, "Add",
                        MethodSignature.CreateInstance(lib.Void, Of(lib.Object, lib.Object))));
                }
                c.Add(CilOpCodes.Ret);
            }, ctorFlags | MethodAttributes.Static);

            // 42 + 50 + 5 + 3 + 4 = 104
            module.ManagedEntryPointMethod = AddMethod(program, "Main", lib.Int32, c =>
            {
                c.Add(CilOpCodes.Call, tiny);
                c.Add(CilOpCodes.Call, fat);
                c.Add(CilOpCodes.Add);
                c.Add(CilOpCodes.Newobj, derivedCtor);
                c.Add(CilOpCodes.Callvirt, shapeValue);
                c.Add(CilOpCodes.Add);
                c.Add(CilOpCodes.Call, genericCall);
                c.Add(CilOpCodes.Add);
                c.Add(CilOpCodes.Newobj, closingCtor);
                c.Add(CilOpCodes.Callvirt, new MemberReference(stream, "Dispose", MethodSignature.CreateInstance(lib.Void)));
                c.Add(CilOpCodes.Ldsfld, closed);
                c.Add(CilOpCodes.Add);
                c.Add(CilOpCodes.Ret);
            });

            module.Write(path);
        }

        private sealed class ListLogger : ILogger
        {
            private readonly List<string> _lines;
            public ListLogger(List<string> lines) => _lines = lines;
            public void Success(string message) => _lines.Add(message);
            public void Warning(string message) => _lines.Add(message);
            public void Error(string message) => _lines.Add(message);
            public void Info(string message) => _lines.Add(message);
            public void InfoStr(string message, string message2) => _lines.Add(message + message2);
        }
    }
}
