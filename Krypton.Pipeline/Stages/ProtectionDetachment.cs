using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.PE.DotNet.Cil;

namespace Krypton.Pipeline.Stages
{
    // Cuts the last ties between recovered code and the protection. Without this the output has
    // every body and still doesn't start: the code asks the protection's VM for the numbers its
    // jumps depend on, and that VM isn't there anymore.
    internal static class ProtectionDetachment
    {
        private static readonly HashSet<string> DebuggerChecks = new HashSet<string>(StringComparer.Ordinal)
        {
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "NtSetInformationThread", "ZwQueryInformationProcess", "ZwSetInformationThread"
        };

        // Reactor keeps integers in one object that its VM fills at startup. They never change
        // later, so "singleton.field" is a constant. values has what they were at runtime.
        public static int InlineConstants(ModuleDefinition module, IReadOnlyDictionary<uint, int> values)
        {
            if (values.Count == 0)
                return 0;

            var methods = module.GetAllTypes().SelectMany(t => t.Methods).Where(m => m.CilMethodBody != null).ToList();

            // A field that other code writes to is a variable, whatever value it had.
            var written = new HashSet<uint>();
            foreach (var method in methods)
            {
                foreach (var instruction in method.CilMethodBody.Instructions)
                {
                    if ((instruction.OpCode.Code == CilCode.Stfld || instruction.OpCode.Code == CilCode.Ldflda) &&
                        instruction.Operand is IFieldDescriptor field &&
                        field.DeclaringType?.FullName != method.DeclaringType?.FullName)
                    {
                        written.Add(Token(field));
                    }
                }
            }

            var count = 0;
            foreach (var method in methods)
            {
                var code = method.CilMethodBody.Instructions;
                for (var i = 0; i + 1 < code.Count; i++)
                {
                    if (code[i].OpCode.Code != CilCode.Ldsfld || code[i + 1].OpCode.Code != CilCode.Ldfld ||
                        !(code[i].Operand is IFieldDescriptor singleton) ||
                        !(code[i + 1].Operand is IFieldDescriptor number) ||
                        singleton.DeclaringType == null ||
                        singleton.Signature?.FieldType?.FullName != singleton.DeclaringType.FullName ||
                        number.DeclaringType?.FullName != singleton.DeclaringType.FullName ||
                        singleton.DeclaringType.FullName == method.DeclaringType?.FullName ||
                        number.Signature?.FieldType?.FullName != "System.Int32" ||
                        written.Contains(Token(number)) ||
                        !values.TryGetValue(Token(number), out var value))
                    {
                        continue;
                    }

                    // In place, so that jumps to these instructions stay valid.
                    code[i].ReplaceWithNop();
                    code[i + 1].ReplaceWith(CilOpCodes.Ldc_I4, value);
                    count++;
                }
            }

            return count;
        }

        // A type that imports several debugger checks is there to detect analysis. Its methods
        // that end the process are emptied; what they protect stays as it is.
        public static List<MethodDefinition> RemoveSelfDestruct(ModuleDefinition module)
        {
            var removed = new List<MethodDefinition>();
            foreach (var type in module.GetAllTypes())
            {
                var checks = type.Methods
                    .Select(m => m.ImplementationMap?.Name?.ToString())
                    .Where(n => n != null && DebuggerChecks.Contains(n)).Distinct().Count();
                if (checks < 2)
                    continue;

                foreach (var method in type.Methods)
                {
                    if (method.CilMethodBody == null || method.Signature.ParameterTypes.Count != 0 ||
                        method.Signature.ReturnsValue || method.IsConstructor ||
                        !method.CilMethodBody.Instructions.Any(EndsProcess))
                    {
                        continue;
                    }

                    var body = new CilMethodBody();
                    body.Instructions.Add(CilOpCodes.Ret);
                    method.CilMethodBody = body;
                    removed.Add(method);
                }
            }

            return removed;
        }

        private static bool EndsProcess(CilInstruction instruction)
        {
            var called = instruction.Operand as IMethodDescriptor;
            var type = called?.DeclaringType?.FullName;
            return type == "System.Environment" && (called.Name == "Exit" || called.Name == "FailFast") ||
                   type == "System.Diagnostics.Process" && called.Name == "Kill";
        }

        private static uint Token(IFieldDescriptor field) => ((IMetadataMember) field).MetadataToken.ToUInt32();
    }
}
