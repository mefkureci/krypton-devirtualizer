using System;
using System.Collections.Generic;
using System.Linq;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Signatures;
using Krypton.Core;
using Krypton.Core.Architecture;

namespace Krypton.Pipeline.Stages
{
    // Compilers emit arrays in a few fixed shapes. The operands alone give them away (a
    // length, an element type, indices that count up), so they name the opcodes without
    // looking at the opcode table and without knowing any VM byte in advance:
    //
    //   new[] { a, b, c }     ldc n; newarr T; (dup; ldc i; value; stelem)*
    //   new[] { constants }   ldc n; newarr T; dup; ldtoken field; call InitializeArray
    //   array.Length          load array; ldlen; conv.i4
    //   f(b, k, b.Length - k) the only operation that keeps offset + count inside b is sub
    //
    // A shape is used only if nothing in the file contradicts it. The last one is a guess:
    // other operations give valid IL too, so it's reported as such.
    internal static class ArrayIdiomAnchoring
    {
        internal const string Source = "array-idiom";
        internal const string GuessSource = "array-idiom-guess";

        private const int MinimumElements = 3;
        private const int MinimumLengthSites = 3;
        private const int MaxValueInstructions = 32;
        private const int MaxSolvedInstructions = 128;
        private const long SolverNodes = 100_000L;

        internal sealed class Idiom
        {
            public string Description { get; set; }
            public bool IsGuess { get; set; }
            public Dictionary<int, VMOpCode> OpCodes { get; } = new Dictionary<int, VMOpCode>();
        }

        // Needs only operands, so it can run before anything is known about the table.
        public static ISet<int> ApplyInitializers(DevirtualizationCtx ctx) => Apply(ctx, FindInitializers(ctx));

        // Needs to know which bytes load variables, so it runs after those are settled.
        public static ISet<int> ApplyLengths(DevirtualizationCtx ctx)
        {
            var applied = Apply(ctx, FindLengths(ctx));
            applied.UnionWith(Apply(ctx, FindRemainingLengths(ctx)));
            return applied;
        }

        internal static List<Idiom> FindInitializers(DevirtualizationCtx ctx)
        {
            var found = new List<Idiom>();
            foreach (var method in Methods(ctx))
            {
                var code = method.MethodBody.Instructions;
                for (var i = 0; i + 4 < code.Count; i++)
                {
                    if (!(code[i].Operand is int length) || length <= 0 ||
                        !(code[i + 1].Operand is int typeToken) ||
                        !(TypeConstraintAnchoring.Lookup(ctx, typeToken) is ITypeDefOrRef elementType) ||
                        code[i + 2].Operand != null)
                    {
                        continue;
                    }

                    var idiom = MatchRuntimeInitializer(ctx, code, i) ??
                                MatchElementStores(ctx, code, i, length, elementType);
                    if (idiom == null)
                        continue;

                    idiom.Description += $" (MethodKey {method.MethodKey}, instruction {i})";
                    found.Add(idiom);
                }
            }

            return found;
        }

        private static Idiom MatchRuntimeInitializer(DevirtualizationCtx ctx, IList<VMInstruction> code, int start)
        {
            if (!(code[start + 3].Operand is int fieldToken) ||
                !(TypeConstraintAnchoring.Lookup(ctx, fieldToken) is IFieldDescriptor) ||
                !(code[start + 4].Operand is int methodToken) ||
                !(TypeConstraintAnchoring.Lookup(ctx, methodToken) is IMethodDescriptor called) ||
                called.Name != "InitializeArray" ||
                called.DeclaringType?.FullName != "System.Runtime.CompilerServices.RuntimeHelpers")
            {
                return null;
            }

            return Create("array filled by InitializeArray", false,
                (code[start].VmByte, VMOpCode.Ldc_I4),
                (code[start + 1].VmByte, VMOpCode.Newarr),
                (code[start + 2].VmByte, VMOpCode.Dup),
                (code[start + 3].VmByte, VMOpCode.Ldtoken));
        }

        private static Idiom MatchElementStores(
            DevirtualizationCtx ctx, IList<VMInstruction> code, int start, int length, ITypeDefOrRef elementType)
        {
            var constant = code[start].VmByte;
            var dup = code[start + 2].VmByte;

            bool IsElementStart(int at, int after, out int element)
            {
                element = -1;
                if (at + 1 >= code.Count || code[at].VmByte != dup || code[at + 1].VmByte != constant ||
                    !(code[at + 1].Operand is int value) || value <= after || value >= length)
                {
                    return false;
                }

                element = value;
                return true;
            }

            var position = start + 2;
            if (!IsElementStart(position, -1, out var index))
                return null;

            var store = -1;
            var elements = 1;
            while (true)
            {
                // The store is the instruction right before the next element starts.
                var next = -1;
                var nextIndex = -1;
                var limit = Math.Min(code.Count - 1, position + MaxValueInstructions);
                for (var at = position + 4; at < limit; at++)
                {
                    if (code[at].VmByte != dup || code[at + 1].VmByte != constant)
                        continue;
                    // The compiler never goes back, so this would be something else.
                    if (!IsElementStart(at, index, out nextIndex))
                        return null;
                    next = at;
                    break;
                }

                if (next < 0)
                    break;
                if (store >= 0 && code[next - 1].VmByte != store)
                    return null;
                store = code[next - 1].VmByte;
                position = next;
                index = nextIndex;
                elements++;
            }

            if (elements < MinimumElements || store == dup || store == constant ||
                !TryGetStore(ctx, elementType, code, store, out var storeOpCode))
            {
                return null;
            }

            // The last element has a store as well, although no other element follows it.
            if (!code.Skip(position + 2).Take(MaxValueInstructions).Any(c => c.VmByte == store))
                return null;

            return Create($"array of {elements} listed elements", false,
                (constant, VMOpCode.Ldc_I4),
                (code[start + 1].VmByte, VMOpCode.Newarr),
                (dup, VMOpCode.Dup),
                (store, storeOpCode));
        }

        private static bool TryGetStore(
            DevirtualizationCtx ctx, ITypeDefOrRef elementType, IList<VMInstruction> code, int store, out VMOpCode opCode)
        {
            opCode = VMOpCode.Stelem;
            var operand = code.First(c => c.VmByte == store).Operand;
            if (operand != null)
                return operand is int token && TypeConstraintAnchoring.Lookup(ctx, token) is ITypeDefOrRef;

            switch (elementType.FullName)
            {
                case "System.Boolean":
                case "System.Byte":
                case "System.SByte":
                    opCode = VMOpCode.Stelem_I1;
                    return true;
                case "System.Char":
                case "System.Int16":
                case "System.UInt16":
                    opCode = VMOpCode.Stelem_I2;
                    return true;
                case "System.Int32":
                case "System.UInt32":
                    opCode = VMOpCode.Stelem_I4;
                    return true;
                case "System.Int64":
                case "System.UInt64":
                    opCode = VMOpCode.Stelem_I8;
                    return true;
                case "System.Single":
                    opCode = VMOpCode.Stelem_R4;
                    return true;
                case "System.Double":
                    opCode = VMOpCode.Stelem_R8;
                    return true;
                case "System.IntPtr":
                case "System.UIntPtr":
                    opCode = VMOpCode.Stelem_I;
                    return true;
                case "System.String":
                case "System.Object":
                    opCode = VMOpCode.Stelem_Ref;
                    return true;
            }

            // An enum or a type that can't be read could need another store.
            var definition = elementType.Resolve();
            opCode = VMOpCode.Stelem_Ref;
            return definition != null && !definition.IsValueType;
        }

        internal static List<Idiom> FindLengths(DevirtualizationCtx ctx)
        {
            var found = new List<Idiom>();
            var sites = new Dictionary<int, List<int>>(); // byte -> byte after each of its uses
            var rejected = new HashSet<int>();
            var typed = new HashSet<int>(); // bytes with a site where the variable is surely an array
            foreach (var method in Methods(ctx))
            {
                var code = method.MethodBody.Instructions;
                for (var i = 0; i < code.Count; i++)
                {
                    var vmByte = code[i].VmByte;
                    if (code[i].Operand != null || rejected.Contains(vmByte))
                        continue;
                    if (i == 0 || i + 1 >= code.Count || !LoadsArray(ctx, method, code[i - 1], out var isCertain))
                    {
                        rejected.Add(vmByte);
                        continue;
                    }

                    if (isCertain)
                        typed.Add(vmByte);
                    if (!sites.TryGetValue(vmByte, out var followers))
                        sites[vmByte] = followers = new List<int>();
                    followers.Add(code[i + 1].Operand == null ? code[i + 1].VmByte : -1);
                }
            }

            foreach (var pair in sites.Where(p => !rejected.Contains(p.Key) && typed.Contains(p.Key) && p.Value.Count >= MinimumLengthSites))
            {
                // Without the conversion it could be any use of an array. A plain "length != 0"
                // has none, so a few sites may go without.
                var conversion = pair.Value.Where(f => f >= 0).GroupBy(f => f).OrderByDescending(g => g.Count()).FirstOrDefault();
                if (conversion == null || conversion.Key == pair.Key || conversion.Count() * 3 < pair.Value.Count * 2)
                    continue;
                found.Add(Create($"array length at {pair.Value.Count} sites", false,
                    (pair.Key, VMOpCode.Ldlen), (conversion.Key, VMOpCode.Conv_I4)));
            }

            return found;
        }

        internal static List<Idiom> FindRemainingLengths(DevirtualizationCtx ctx)
        {
            var found = new List<Idiom>();
            foreach (var method in Methods(ctx))
            {
                var code = method.MethodBody.Instructions;
                for (var i = 7; i < code.Count; i++)
                {
                    // buffer; k; buffer; ldlen; conv.i4; k; ?; call(..., T[] buffer, int offset, int count)
                    if (!(code[i].Operand is int token) ||
                        !(TypeConstraintAnchoring.Lookup(ctx, token) is IMethodDescriptor called) ||
                        !TakesBufferRange(called.Signature) ||
                        code[i - 1].Operand != null ||
                        Known(ctx, code[i - 3]) != VMOpCode.Conv_I4 ||
                        Known(ctx, code[i - 4]) != VMOpCode.Ldlen ||
                        !Same(code[i - 2], code[i - 6]) || !(code[i - 2].Operand is int offset) || offset <= 0 ||
                        Known(ctx, code[i - 2]) != VMOpCode.Ldc_I4 ||
                        !Same(code[i - 5], code[i - 7]) || !LoadsArray(ctx, method, code[i - 5], out _))
                    {
                        continue;
                    }

                    found.Add(Create($"rest of a buffer (MethodKey {method.MethodKey}, instruction {i})", true,
                        (code[i - 1].VmByte, VMOpCode.Sub)));
                }
            }

            return found;
        }

        private static bool TakesBufferRange(MethodSignature signature)
        {
            var parameters = signature?.ParameterTypes;
            return parameters != null && parameters.Count >= 3 &&
                   parameters[parameters.Count - 1].FullName == "System.Int32" &&
                   parameters[parameters.Count - 2].FullName == "System.Int32" &&
                   parameters[parameters.Count - 3] is SzArrayTypeSignature;
        }

        private static bool Same(VMInstruction left, VMInstruction right) =>
            left.VmByte == right.VmByte && Equals(left.Operand, right.Operand);

        private static VMOpCode Known(DevirtualizationCtx ctx, VMInstruction instruction) =>
            ctx.PatternMatcher.GetOpCodeValue(instruction.VmByte);

        private static bool LoadsArray(
            DevirtualizationCtx ctx, VMMethod method, VMInstruction instruction, out bool isCertain)
        {
            isCertain = false;
            if (!(instruction.Operand is int index) || index < 0)
                return false;

            ITypeDescriptor type = null;
            switch (Known(ctx, instruction))
            {
                case VMOpCode.Ldloc:
                    if (index < method.MethodBody.Locals.Count)
                        type = method.MethodBody.Locals[index];
                    // Locals of a type that couldn't be read are recorded as Object.
                    if (type?.FullName == "System.Object")
                        return true;
                    break;
                case VMOpCode.Ldarg:
                    if (method.Parent?.Signature == null)
                        return false;
                    if (!method.Parent.IsStatic)
                        index--;
                    if (index >= 0 && index < method.Parent.Signature.ParameterTypes.Count)
                        type = method.Parent.Signature.ParameterTypes[index];
                    break;
                case VMOpCode.Ldfld:
                case VMOpCode.Ldsfld:
                    type = (TypeConstraintAnchoring.Lookup(ctx, index) as IFieldDescriptor)?.Signature?.FieldType;
                    break;
            }

            isCertain = type != null && TypeConstraintAnchoring.ClassifyDescriptor(type) == StackTypeKind.Array;
            return isCertain;
        }

        private static IEnumerable<VMMethod> Methods(DevirtualizationCtx ctx) =>
            (ctx?.VirtualizedMethods ?? Array.Empty<VMMethod>())
            .Where(m => m?.MethodBody?.Instructions != null && m.DecodeError == null &&
                        m.MethodBody.Instructions.All(i => i != null));

        private static Idiom Create(string description, bool isGuess, params (int VmByte, VMOpCode OpCode)[] opCodes)
        {
            var idiom = new Idiom { Description = description, IsGuess = isGuess };
            foreach (var (vmByte, opCode) in opCodes)
            {
                // One byte in two roles: this isn't the shape it looks like.
                if (idiom.OpCodes.TryGetValue(vmByte, out var other) && other != opCode)
                    return null;
                idiom.OpCodes[vmByte] = opCode;
            }

            return idiom;
        }

        private static ISet<int> Apply(DevirtualizationCtx ctx, List<Idiom> idioms)
        {
            var applied = new HashSet<int>();
            idioms.RemoveAll(i => i == null);
            if (idioms.Count == 0 || ctx.PatternMatcher == null)
                return applied;

            // Two idioms that name the same byte differently refute each other.
            var contested = idioms.SelectMany(i => i.OpCodes).GroupBy(p => p.Key)
                .Where(g => g.Select(p => p.Value).Distinct().Count() > 1)
                .Select(g => g.Key).ToHashSet();

            IDictionary<int, HashSet<VMOpCode>> candidates = null;
            var accepted = new Dictionary<int, VMOpCode>();
            foreach (var idiom in idioms.OrderBy(i => i.IsGuess).ThenByDescending(i => i.OpCodes.Count))
            {
                if (idiom.OpCodes.All(p => accepted.TryGetValue(p.Key, out var same) && same == p.Value ||
                                           ctx.AnchoredOpcodes.Contains(p.Key) && Known(ctx, p.Key) == p.Value))
                {
                    continue;
                }

                candidates ??= TypeConstraintAnchoring.Propagate(ctx).Candidates;
                var reason = idiom.OpCodes.Keys.Any(contested.Contains)
                    ? "two idioms disagree about a byte"
                    : FindContradiction(ctx, idiom, accepted, candidates);
                if (reason != null)
                {
                    ctx.Options.Logger.Info($"Array idiom not used: {idiom.Description}: {reason}.");
                    continue;
                }

                foreach (var pair in idiom.OpCodes)
                {
                    if (accepted.ContainsKey(pair.Key))
                        continue;
                    accepted[pair.Key] = pair.Value;
                    if (IsMeasured(ctx, pair.Key))
                        continue;

                    var previous = Known(ctx, pair.Key);
                    Pin(ctx, pair.Key, pair.Value, idiom.IsGuess);
                    applied.Add(pair.Key);
                    ctx.Options.Logger.Info(
                        $"Array idiom: vm 0x{pair.Key:X2} {previous} -> {pair.Value}{(idiom.IsGuess ? " (guess)" : "")}: {idiom.Description}.");
                }
            }

            return applied;
        }

        private static VMOpCode Known(DevirtualizationCtx ctx, int vmByte) => ctx.PatternMatcher.GetOpCodeValue(vmByte);

        private static bool IsMeasured(DevirtualizationCtx ctx, int vmByte)
        {
            if (ctx.AnchoredOpcodes.Contains(vmByte))
                return true;
            if (ctx.OpcodeConfidence == null || !ctx.OpcodeConfidence.TryGetValue(vmByte, out var confidence))
                return false;
            return confidence.Source == ReturnValueOracle.EvidenceSource ||
                   confidence.Source == OpcodeMapping.RuntimeFieldTruthSource ||
                   confidence.Source == "env-override";
        }

        // Null if nothing in the file speaks against the idiom.
        private static string FindContradiction(
            DevirtualizationCtx ctx,
            Idiom idiom,
            IReadOnlyDictionary<int, VMOpCode> accepted,
            IDictionary<int, HashSet<VMOpCode>> candidates)
        {
            var assignment = accepted.ToDictionary(p => p.Key, p => p.Value);
            foreach (var pair in idiom.OpCodes)
            {
                if (assignment.TryGetValue(pair.Key, out var other) && other != pair.Value)
                    return $"vm 0x{pair.Key:X2} is {other}";
                if (IsMeasured(ctx, pair.Key) && Known(ctx, pair.Key) != pair.Value)
                    return $"vm 0x{pair.Key:X2} was measured as {Known(ctx, pair.Key)}";
                if (!candidates.TryGetValue(pair.Key, out var possible) || !possible.Contains(pair.Value))
                    return $"the operands of vm 0x{pair.Key:X2} don't fit {pair.Value} everywhere";
                assignment[pair.Key] = pair.Value;
            }

            var narrowed = candidates.ToDictionary(
                p => p.Key,
                p => assignment.TryGetValue(p.Key, out var opCode) ? new HashSet<VMOpCode> { opCode } : p.Value);

            foreach (var method in Methods(ctx))
            {
                var code = method.MethodBody.Instructions;
                if (!code.Any(i => idiom.OpCodes.ContainsKey(i.VmByte)))
                    continue;

                // Unknown bytes end the walk, so this only sees what the known ones prove.
                if (!GlobalStackConstraintSolver.IsStackConsistent(ctx, method, assignment, false, out var reason, out _) ||
                    !TypedStackConstraint.IsTypeConsistent(ctx, method, assignment, out reason, out _))
                {
                    return $"MethodKey {method.MethodKey}: {reason}";
                }

                if (code.Count > MaxSolvedInstructions)
                    continue;

                // Some values for the other bytes must make the whole method valid.
                var solved = TargetedJointSolver.Solve(
                    ctx, narrowed, new[] { "key:" + method.MethodKey }, SolverNodes, 1);
                if (solved.Feasible == 0 && (solved.Exhaustive || solved.Explored == 0))
                    return $"MethodKey {method.MethodKey} can't be valid with it ({solved.StopReason})";
            }

            return null;
        }

        private static void Pin(DevirtualizationCtx ctx, int vmByte, VMOpCode opCode, bool isGuess)
        {
            ctx.AnchoredOpcodes.Add(vmByte);
            ctx.PatternMatcher.SetOpCodeValue(opCode, vmByte);
            ctx.OpcodeConfidence ??= new Dictionary<int, OpcodeMappingConfidence>();
            ctx.OpcodeConfidence[vmByte] = isGuess
                ? new OpcodeMappingConfidence(opCode, 0.5, GuessSource)
                : new OpcodeMappingConfidence(opCode, 0.98, Source);
            foreach (var instruction in ctx.VirtualizedMethods.SelectMany(m => m.MethodBody.Instructions))
            {
                if (instruction?.VmByte != vmByte)
                    continue;
                instruction.OpCode = opCode;
                instruction.IsResolved = true;
            }
        }
    }
}
