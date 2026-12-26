using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Serialization;
using Newtonsoft.Json;

namespace Krypton.Runner
{
    // A VM byte with no operand and no distinctive neighbourhood cannot be told apart
    // from its siblings by any amount of static reasoning: Dup and Ldnull both leave a
    // reference where an array is wanted, Ret and Throw both end a method. What does
    // tell them apart is what the method computes -- and the protected assembly still
    // computes it, because its interpreter is intact.
    //
    // So the assignment stops being a guess and becomes a measurement: invoke the
    // original virtualized method to see what it really returns, then evaluate each
    // candidate assignment of the same VM stream and keep the ones that reproduce it.
    // Evaluation is an interpreter rather than emitted IL: a wrong candidate simply
    // throws here, where emitted IL would have to be verified first.
    internal static class ReturnValueOracleRunner
    {
        public sealed class OraclePlan
        {
            public List<OracleMethod> Methods { get; set; } = new List<OracleMethod>();
        }

        public sealed class OracleMethod
        {
            public int MethodKey { get; set; }
            public int MethodToken { get; set; }
            public List<OracleInstruction> Instructions { get; set; } = new List<OracleInstruction>();
            public List<int> LocalTypeTokens { get; set; } = new List<int>();
            public List<Dictionary<string, string>> Candidates { get; set; } =
                new List<Dictionary<string, string>>();
        }

        public sealed class OracleInstruction
        {
            public int VmByte { get; set; }
            public int Operand { get; set; }
            public bool HasOperand { get; set; }
        }

        public sealed class OracleResult
        {
            public List<OracleMethodResult> Methods { get; set; } = new List<OracleMethodResult>();
        }

        public sealed class OracleMethodResult
        {
            public int MethodKey { get; set; }
            public string ObservedValue { get; set; }
            public string ObservedError { get; set; }
            public List<int> MatchingCandidates { get; set; } = new List<int>();

            // Candidates this interpreter cannot judge. They are neither right nor wrong.
            public List<int> InconclusiveCandidates { get; set; } = new List<int>();
            public int Evaluated { get; set; }
        }

        public static int Run(string[] args)
        {
            var targetPath = args[1];
            var outputPath = args[2];
            var planPath = args[3];

            if (!File.Exists(targetPath) || !File.Exists(planPath))
            {
                Console.Error.WriteLine("[ReturnOracle] Target or plan file not found.");
                return 1;
            }

            OraclePlan plan;
            try
            {
                plan = JsonConvert.DeserializeObject<OraclePlan>(File.ReadAllText(planPath));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[ReturnOracle] Plan could not be read: " + ex.Message);
                return 1;
            }

            if (plan?.Methods == null || plan.Methods.Count == 0)
            {
                Console.Error.WriteLine("[ReturnOracle] Plan contains no methods.");
                return 1;
            }

            Assembly assembly;
            try
            {
                assembly = LoadAndInitialize(targetPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[ReturnOracle] Load failed: " + ex.Message);
                return 2;
            }

            var module = assembly.ManifestModule;
            var result = new OracleResult();

            foreach (var method in plan.Methods)
            {
                var row = new OracleMethodResult { MethodKey = method.MethodKey };
                result.Methods.Add(row);

                object observed;
                try
                {
                    observed = InvokeOriginal(module, method.MethodToken);
                }
                catch (Exception ex)
                {
                    row.ObservedError = Describe(ex);
                    Console.WriteLine($"[ReturnOracle] key {method.MethodKey}: original call failed ({row.ObservedError}).");
                    continue;
                }

                row.ObservedValue = Render(observed);
                Console.WriteLine($"[ReturnOracle] key {method.MethodKey}: original returns {row.ObservedValue}");

                for (var i = 0; i < method.Candidates.Count; i++)
                {
                    row.Evaluated++;
                    object produced;
                    try
                    {
                        produced = Evaluate(module, method, method.Candidates[i]);
                    }
                    catch (NotModelledException)
                    {
                        row.InconclusiveCandidates.Add(i);
                        continue;
                    }
                    catch
                    {
                        // Invalid IL, or a throw where the original returned: not the answer.
                        continue;
                    }

                    if (ValuesMatch(observed, produced))
                        row.MatchingCandidates.Add(i);
                }

                Console.WriteLine(
                    $"[ReturnOracle] key {method.MethodKey}: {row.MatchingCandidates.Count} of {row.Evaluated} candidate(s) reproduce it, {row.InconclusiveCandidates.Count} could not be judged.");
            }

            File.WriteAllText(outputPath, JsonConvert.SerializeObject(result, Formatting.Indented));
            Console.WriteLine("[ReturnOracle] Wrote " + outputPath);
            return 0;
        }

        private static object InvokeOriginal(Module module, int token)
        {
            var method = module.ResolveMethod(token) as MethodInfo;
            if (method == null)
                throw new InvalidOperationException("token is not a method");

            var instance = method.IsStatic ? null : CreateInstance(method.DeclaringType);
            return method.Invoke(instance, new object[0]);
        }

        // The oracle methods do not use the instance they hang off, and running a real
        // constructor here would drag in whatever the protection does at construction
        // time, so the instance is allocated without running one.
        private static object CreateInstance(Type type)
        {
            if (type == null)
                return null;
            try
            {
                return FormatterServices.GetUninitializedObject(type);
            }
            catch
            {
                return Activator.CreateInstance(type, nonPublic: true);
            }
        }

        // The candidate may be right; this interpreter just does not implement what it does.
        private sealed class NotModelledException : Exception
        {
            public NotModelledException(string message) : base(message) { }
        }

        // Static fields a candidate writes are put back, so candidates cannot affect each other.
        private static object Evaluate(Module module, OracleMethod method, IDictionary<string, string> assignment)
        {
            var written = new Dictionary<FieldInfo, object>();
            try
            {
                return Interpret(module, method, assignment, written);
            }
            finally
            {
                foreach (var pair in written)
                {
                    try { pair.Key.SetValue(null, pair.Value); }
                    catch (FieldAccessException) { /* initonly after its type ran */ }
                }
            }
        }

        private static object Interpret(
            Module module,
            OracleMethod method,
            IDictionary<string, string> assignment,
            Dictionary<FieldInfo, object> written)
        {
            var stack = new Stack<object>();
            var locals = new Dictionary<int, object>();
            var instructions = method.Instructions;
            var steps = 0;

            for (var index = 0; index >= 0 && index < instructions.Count;)
            {
                if (++steps > 100000)
                    throw new NotModelledException("too many steps");

                var instruction = instructions[index];
                if (!assignment.TryGetValue(Key(instruction.VmByte), out var name))
                    throw new NotModelledException("byte has no value in this candidate");

                var operand = instruction.Operand;
                var next = index + 1;

                if (name.StartsWith("Conv_", StringComparison.Ordinal))
                {
                    stack.Push(ConvertValue(name, stack.Pop()));
                    index = next;
                    continue;
                }

                switch (name)
                {
                    case "Nop":
                        break;
                    case "Dup":
                        stack.Push(stack.Peek());
                        break;
                    case "Pop":
                        stack.Pop();
                        break;
                    case "Ldnull":
                        stack.Push(null);
                        break;
                    case "Ldc_I4":
                        stack.Push(operand);
                        break;
                    case "Ldstr":
                        // The VM stores a raw #US heap offset; ResolveString wants the
                        // token, so the string-table tag goes back on.
                        stack.Push(module.ResolveString(
                            (operand & unchecked((int) 0xFF000000)) == 0x70000000
                                ? operand
                                : 0x70000000 | operand));
                        break;
                    case "Ldtoken":
                        stack.Push(ResolveHandle(module, operand));
                        break;
                    case "Newarr":
                        stack.Push(Array.CreateInstance(module.ResolveType(operand), PopIndex(stack)));
                        break;
                    case "Ldlen":
                        stack.Push(((Array) stack.Pop()).Length);
                        break;

                    case "Stloc":
                        locals[operand] = stack.Pop();
                        break;
                    case "Ldloc":
                        if (!locals.TryGetValue(operand, out var local))
                            throw new NotModelledException("local read before it is written");
                        stack.Push(local);
                        break;

                    case "Ldsfld":
                    {
                        var field = module.ResolveField(operand);
                        if (!field.IsStatic)
                            throw new InvalidOperationException("instance field without an instance");
                        stack.Push(ToStack(field.GetValue(null), field.FieldType));
                        break;
                    }
                    case "Stsfld":
                    {
                        var field = module.ResolveField(operand);
                        if (!field.IsStatic)
                            throw new InvalidOperationException("instance field without an instance");
                        if (!written.ContainsKey(field))
                            written[field] = field.GetValue(null);
                        field.SetValue(null, FromStack(stack.Pop(), field.FieldType));
                        break;
                    }
                    case "Ldfld":
                    {
                        var field = module.ResolveField(operand);
                        stack.Push(ToStack(field.GetValue(stack.Pop()), field.FieldType));
                        break;
                    }
                    case "Stfld":
                    {
                        var field = module.ResolveField(operand);
                        var value = FromStack(stack.Pop(), field.FieldType);
                        field.SetValue(stack.Pop(), value);
                        break;
                    }

                    case "Call":
                    case "Callvirt":
                    {
                        var target = module.ResolveMethod(operand) as MethodInfo;
                        if (target == null)
                            throw new NotModelledException("constructor call");
                        var arguments = PopArguments(stack, target.GetParameters());
                        var instance = target.IsStatic ? null : stack.Pop();
                        var value = target.Invoke(instance, arguments);
                        if (target.ReturnType != typeof(void))
                            stack.Push(ToStack(value, target.ReturnType));
                        break;
                    }

                    case "Newobj":
                    {
                        var constructor = module.ResolveMethod(operand) as ConstructorInfo;
                        if (constructor == null)
                            throw new InvalidOperationException("newobj target is not a constructor");
                        stack.Push(constructor.Invoke(PopArguments(stack, constructor.GetParameters())));
                        break;
                    }

                    case "Box":
                        stack.Push(FromStack(stack.Pop(), module.ResolveType(operand)));
                        break;
                    case "Unbox_Any":
                    {
                        var type = module.ResolveType(operand);
                        var value = stack.Pop();
                        if (type.IsValueType && value == null)
                            throw new NullReferenceException();
                        if (value != null && !type.IsInstanceOfType(value))
                            throw new InvalidCastException();
                        stack.Push(ToStack(value, type));
                        break;
                    }
                    case "Castclass":
                    case "Isinst":
                    {
                        var value = stack.Pop();
                        if (value == null || module.ResolveType(operand).IsInstanceOfType(value))
                            stack.Push(value);
                        else if (name == "Isinst")
                            stack.Push(null);
                        else
                            throw new InvalidCastException();
                        break;
                    }

                    case "Add":
                    case "Sub":
                    case "Mul":
                    case "Div":
                    case "Div_Un":
                    case "Rem":
                    case "Rem_Un":
                    case "And":
                    case "Or":
                    case "Xor":
                    case "Shl":
                    case "Shr":
                    case "Shr_Un":
                    case "Add_Ovf":
                    case "Sub_Ovf":
                    case "Mul_Ovf":
                    {
                        var right = stack.Pop();
                        stack.Push(Arithmetic(name, stack.Pop(), right));
                        break;
                    }
                    case "Neg":
                    {
                        var value = stack.Pop();
                        stack.Push(value is double d ? -d : Arithmetic("Sub", value is long ? 0L : (object) 0, value));
                        break;
                    }
                    case "Not":
                    {
                        var value = stack.Pop();
                        stack.Push(Arithmetic("Xor", value, value is long ? -1L : (object) -1));
                        break;
                    }

                    case "Ceq":
                    case "Cgt":
                    case "Cgt_Un":
                    case "Clt":
                    case "Clt_Un":
                    {
                        var right = stack.Pop();
                        stack.Push(Compare(name, stack.Pop(), right) ? 1 : 0);
                        break;
                    }

                    case "Br":
                        next = operand;
                        break;
                    case "BrTrue":
                        next = IsTrue(stack.Pop()) ? operand : index + 1;
                        break;
                    case "BrFalse":
                        next = IsTrue(stack.Pop()) ? index + 1 : operand;
                        break;
                    case "BrEqual":
                    case "BrNotEqual":
                    case "BrLessThan":
                    case "BrLessThan_Un":
                    case "BrLessOrEqual":
                    case "BrLessOrEqual_Un":
                    case "BrGreaterThan":
                    case "BrGreaterThan_Un":
                    case "BrGreaterOrEqual":
                    case "BrGreaterOrEqual_Un":
                    {
                        var right = stack.Pop();
                        if (Branches(name, stack.Pop(), right))
                            next = operand;
                        break;
                    }

                    case "Ret":
                        if (stack.Count != 1)
                            throw new InvalidOperationException("wrong stack depth at ret");
                        return stack.Pop();

                    case "Throw":
                        throw new InvalidOperationException("candidate throws");

                    default:
                        if (name.StartsWith("Stelem", StringComparison.Ordinal))
                        {
                            var value = stack.Pop();
                            var elementIndex = PopIndex(stack);
                            var array = (Array) stack.Pop();
                            var elementType = array.GetType().GetElementType();
                            CheckElement(name, elementType);
                            array.SetValue(FromStack(value, elementType), elementIndex);
                            break;
                        }

                        if (name.StartsWith("Ldelem", StringComparison.Ordinal) && name != "Ldelema")
                        {
                            var elementIndex = PopIndex(stack);
                            var array = (Array) stack.Pop();
                            var elementType = array.GetType().GetElementType();
                            CheckElement(name, elementType);
                            stack.Push(ToStack(array.GetValue(elementIndex), elementType));
                            break;
                        }

                        throw new NotModelledException("opcode not modelled: " + name);
                }

                index = next;
            }

            throw new InvalidOperationException("candidate ran off the end");
        }

        private static object[] PopArguments(Stack<object> stack, ParameterInfo[] parameters)
        {
            var arguments = new object[parameters.Length];
            for (var i = parameters.Length - 1; i >= 0; i--)
            {
                if (parameters[i].ParameterType.IsByRef || parameters[i].ParameterType.IsPointer)
                    throw new NotModelledException("byref argument");
                arguments[i] = FromStack(stack.Pop(), parameters[i].ParameterType);
            }

            return arguments;
        }

        private static int PopIndex(Stack<object> stack)
        {
            var value = stack.Pop();
            if (value is int index)
                return index;
            throw new InvalidOperationException("index is not an int32");
        }

        // The width in the opcode has to fit the array it is used on.
        private static void CheckElement(string name, Type elementType)
        {
            var suffix = name.Substring(name.IndexOf("elem", StringComparison.Ordinal) + 4);
            if (suffix.Length == 0)
                return;
            if (suffix == "_Ref")
            {
                if (elementType.IsValueType)
                    throw new InvalidOperationException("reference access on a value array");
                return;
            }

            int width;
            if (!elementType.IsPrimitive && !elementType.IsEnum || !int.TryParse(suffix.Substring(2), out width))
                throw new NotModelledException("element access " + name);
            var primitive = elementType.IsEnum ? Enum.GetUnderlyingType(elementType) : elementType;
            // Marshal.SizeOf reports the unmanaged size, which is wrong for these two.
            var size = primitive == typeof(bool) ? 1
                : primitive == typeof(char) ? 2
                : System.Runtime.InteropServices.Marshal.SizeOf(primitive);
            if (size != width || suffix[1] == 'R' != (primitive == typeof(float) || primitive == typeof(double)))
                throw new InvalidOperationException("element width does not match");
            // The value loaded depends on the sign, which the array type alone does not settle.
            var unsigned = primitive == typeof(byte) || primitive == typeof(bool) ||
                           primitive == typeof(ushort) || primitive == typeof(char);
            var signed = primitive == typeof(sbyte) || primitive == typeof(short);
            if (name[0] == 'L' && (suffix[1] == 'I' && unsigned || suffix[1] == 'U' && signed))
                throw new NotModelledException("element sign " + name);
        }

        // The CLR stack only knows int32, int64, native int, float and references.
        private static object ToStack(object value, Type type)
        {
            if (value == null || !type.IsPrimitive && !type.IsEnum)
                return value;

            switch (Type.GetTypeCode(type))
            {
                case TypeCode.Boolean: return (bool) value ? 1 : 0;
                case TypeCode.Char: return (int) (char) value;
                case TypeCode.SByte:
                case TypeCode.Byte:
                case TypeCode.Int16:
                case TypeCode.UInt16:
                case TypeCode.Int32: return Convert.ToInt32(value);
                case TypeCode.UInt32: return unchecked((int) Convert.ToUInt32(value));
                case TypeCode.Int64: return Convert.ToInt64(value);
                case TypeCode.UInt64: return unchecked((long) Convert.ToUInt64(value));
                case TypeCode.Single:
                case TypeCode.Double: return Convert.ToDouble(value);
                default: return value;
            }
        }

        private static object FromStack(object value, Type type)
        {
            if (value == null || type.IsInstanceOfType(value) && !type.IsPrimitive)
                return value;
            if (type.IsEnum)
                return Enum.ToObject(type, FromStack(value, Enum.GetUnderlyingType(type)));
            if (value is double number)
            {
                if (type == typeof(double)) return number;
                if (type == typeof(float)) return (float) number;
                return value;
            }

            if (!(value is int) && !(value is long))
                return value;
            var wide = Convert.ToInt64(value);
            unchecked
            {
                if (value is long)
                {
                    if (type == typeof(long)) return wide;
                    if (type == typeof(ulong)) return (ulong) wide;
                    return value;
                }

                switch (Type.GetTypeCode(type))
                {
                    case TypeCode.Boolean: return wide != 0;
                    case TypeCode.Char: return (char) wide;
                    case TypeCode.SByte: return (sbyte) wide;
                    case TypeCode.Byte: return (byte) wide;
                    case TypeCode.Int16: return (short) wide;
                    case TypeCode.UInt16: return (ushort) wide;
                    case TypeCode.Int32: return (int) wide;
                    case TypeCode.UInt32: return (uint) wide;
                    default: return value;
                }
            }
        }

        private static object Arithmetic(string name, object left, object right)
        {
            var isShift = name.StartsWith("Sh", StringComparison.Ordinal);
            unchecked
            {
                if (left is int a && right is int b)
                {
                    switch (name)
                    {
                        case "Add": return a + b;
                        case "Sub": return a - b;
                        case "Mul": return a * b;
                        case "Div": return a / b;
                        case "Div_Un": return (int) ((uint) a / (uint) b);
                        case "Rem": return a % b;
                        case "Rem_Un": return (int) ((uint) a % (uint) b);
                        case "And": return a & b;
                        case "Or": return a | b;
                        case "Xor": return a ^ b;
                        case "Shl": return a << b;
                        case "Shr": return a >> b;
                        case "Shr_Un": return (int) ((uint) a >> b);
                        case "Add_Ovf": return checked(a + b);
                        case "Sub_Ovf": return checked(a - b);
                        case "Mul_Ovf": return checked(a * b);
                    }
                }

                if (left is long x && (right is long || isShift && right is int))
                {
                    var y = Convert.ToInt64(right);
                    switch (name)
                    {
                        case "Add": return x + y;
                        case "Sub": return x - y;
                        case "Mul": return x * y;
                        case "Div": return x / y;
                        case "Div_Un": return (long) ((ulong) x / (ulong) y);
                        case "Rem": return x % y;
                        case "Rem_Un": return (long) ((ulong) x % (ulong) y);
                        case "And": return x & y;
                        case "Or": return x | y;
                        case "Xor": return x ^ y;
                        case "Shl": return x << (int) y;
                        case "Shr": return x >> (int) y;
                        case "Shr_Un": return (long) ((ulong) x >> (int) y);
                        case "Add_Ovf": return checked(x + y);
                        case "Sub_Ovf": return checked(x - y);
                        case "Mul_Ovf": return checked(x * y);
                    }
                }

                if (left is double p && right is double q)
                {
                    switch (name)
                    {
                        case "Add": return p + q;
                        case "Sub": return p - q;
                        case "Mul": return p * q;
                        case "Div": return p / q;
                        case "Rem": return p % q;
                    }
                }
            }

            if (left is IntPtr || right is IntPtr || left is UIntPtr || right is UIntPtr)
                throw new NotModelledException("native int arithmetic");
            throw new InvalidOperationException("operand types do not fit " + name);
        }

        private static bool Compare(string name, object left, object right)
        {
            unchecked
            {
                if (left is int a && right is int b)
                {
                    switch (name)
                    {
                        case "Ceq": return a == b;
                        case "Cgt": return a > b;
                        case "Clt": return a < b;
                        case "Cgt_Un": return (uint) a > (uint) b;
                        case "Clt_Un": return (uint) a < (uint) b;
                    }
                }

                if (left is long x && right is long y)
                {
                    switch (name)
                    {
                        case "Ceq": return x == y;
                        case "Cgt": return x > y;
                        case "Clt": return x < y;
                        case "Cgt_Un": return (ulong) x > (ulong) y;
                        case "Clt_Un": return (ulong) x < (ulong) y;
                    }
                }

                if (left is double p && right is double q)
                {
                    switch (name)
                    {
                        case "Ceq": return p == q;
                        case "Cgt": return p > q;
                        case "Clt": return p < q;
                        case "Cgt_Un": return !(p <= q);
                        case "Clt_Un": return !(p >= q);
                    }
                }
            }

            // Value types other than the numbers above are not comparable this way.
            if (left is ValueType || right is ValueType)
                throw new NotModelledException("comparison of these operand types");
            if (name == "Ceq")
                return ReferenceEquals(left, right);
            if (name == "Cgt_Un" && right == null)
                return left != null;
            throw new InvalidOperationException("operand types do not fit " + name);
        }

        private static bool Branches(string name, object left, object right)
        {
            var isDouble = left is double;
            var unsigned = name.EndsWith("_Un", StringComparison.Ordinal);
            switch (unsigned ? name.Substring(0, name.Length - 3) : name)
            {
                case "BrEqual": return Compare("Ceq", left, right);
                case "BrNotEqual": return !Compare("Ceq", left, right);
                case "BrLessThan": return Compare(unsigned ? "Clt_Un" : "Clt", left, right);
                case "BrGreaterThan": return Compare(unsigned ? "Cgt_Un" : "Cgt", left, right);
                // For floats the negated comparison flips how NaN is ordered.
                case "BrLessOrEqual": return !Compare(unsigned != isDouble ? "Cgt_Un" : "Cgt", left, right);
                case "BrGreaterOrEqual": return !Compare(unsigned != isDouble ? "Clt_Un" : "Clt", left, right);
                default: throw new NotModelledException(name);
            }
        }

        private static object ConvertValue(string name, object value)
        {
            if (name.Contains("_Ovf") || name == "Conv_I" || name == "Conv_U" || name == "Conv_R_Un")
            {
                // Overflow checks only matter when they trap; the common in-range case is plain.
                if (name != "Conv_Ovf_I4" || !(value is int || value is long))
                    throw new NotModelledException(name);
                return checked((int) Convert.ToInt64(value));
            }

            unchecked
            {
                if (value is int || value is long)
                {
                    var wide = Convert.ToInt64(value);
                    switch (name)
                    {
                        case "Conv_I1": return (int) (sbyte) wide;
                        case "Conv_U1": return (int) (byte) wide;
                        case "Conv_I2": return (int) (short) wide;
                        case "Conv_U2": return (int) (ushort) wide;
                        case "Conv_I4":
                        case "Conv_U4": return (int) wide;
                        case "Conv_I8": return wide;
                        case "Conv_U8": return value is int ? (long) (uint) (int) wide : wide;
                        case "Conv_R4": return (double) (float) wide;
                        case "Conv_R8": return (double) wide;
                    }
                }

                if (value is double number)
                {
                    switch (name)
                    {
                        case "Conv_R4": return (double) (float) number;
                        case "Conv_R8": return number;
                        case "Conv_I4": return (int) number;
                        case "Conv_I8": return (long) number;
                    }

                    throw new NotModelledException(name + " on a float");
                }
            }

            if (value is ValueType)
                throw new NotModelledException(name + " on " + value.GetType().Name);
            throw new InvalidOperationException("conversion of a reference");
        }

        private static bool IsTrue(object value)
        {
            if (value is int number)
                return number != 0;
            if (value is long wide)
                return wide != 0;
            if (value is ValueType)
                throw new NotModelledException("branch on " + value.GetType().Name);
            return value != null;
        }

        private static object ResolveHandle(Module module, int token)
        {
            var member = module.ResolveMember(token);
            switch (member)
            {
                case Type type:
                    return type.TypeHandle;
                case FieldInfo field:
                    return field.FieldHandle;
                case MethodBase method:
                    return method.MethodHandle;
                default:
                    throw new InvalidOperationException("token is not a member");
            }
        }

        private static bool ValuesMatch(object observed, object produced)
        {
            if (observed == null || produced == null)
                return ReferenceEquals(observed, produced);
            // bool, char, byte and enums come back from the evaluation stack as int32.
            produced = FromStack(produced, observed.GetType());
            if (observed is string left && produced is string right)
                return string.Equals(left, right, StringComparison.Ordinal);

            if (observed is Array observedArray && produced is Array producedArray)
            {
                if (observedArray.Length != producedArray.Length)
                    return false;
                for (var i = 0; i < observedArray.Length; i++)
                {
                    if (!Equals(observedArray.GetValue(i), producedArray.GetValue(i)))
                        return false;
                }

                return true;
            }

            return Equals(observed, produced);
        }

        private static string Render(object value)
        {
            switch (value)
            {
                case null:
                    return "<null>";
                case string text:
                    return text.Length > 120 ? text.Substring(0, 120) + "..." : text;
                case Array array:
                    return array.GetType().GetElementType()?.Name + "[" + array.Length + "]";
                default:
                    return Convert.ToString(value);
            }
        }

        private static string Describe(Exception ex)
        {
            var inner = (ex as TargetInvocationException)?.InnerException ?? ex;
            return inner.GetType().Name + ": " + inner.Message;
        }

        private static string Key(int vmByte) => "0x" + vmByte.ToString("X2");

        private static Assembly LoadAndInitialize(string targetPath)
        {
            ExitGuard.Install();
            ExitGuard.Behavior = ExitGuardBehavior.Suppress;

            var fullPath = Path.GetFullPath(targetPath);
            var baseDir = Path.GetDirectoryName(fullPath);
            AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
            {
                var name = new AssemblyName(e.Name).Name;
                var candidate = Path.Combine(baseDir ?? string.Empty, name + ".dll");
                return File.Exists(candidate) ? Assembly.LoadFrom(candidate) : null;
            };

            var assembly = Assembly.LoadFrom(fullPath);
            foreach (var module in assembly.Modules)
            {
                try { RuntimeHelpers.RunModuleConstructor(module.ModuleHandle); }
                catch { /* protected initializers are best effort */ }
            }

            Type[] types;
            try { types = assembly.GetTypes(); }
            catch (ReflectionTypeLoadException ex) { types = ex.Types; }

            foreach (var type in types)
            {
                if (type == null || type.ContainsGenericParameters)
                    continue;
                try { RuntimeHelpers.RunClassConstructor(type.TypeHandle); }
                catch { /* same */ }
            }

            return assembly;
        }
    }
}
