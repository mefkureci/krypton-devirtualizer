using System.Collections.Generic;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;

namespace Krypton.Core.Architecture
{
    public enum VMMethodStatus
    {
        Unsolved, // the rebuilt code is known to be wrong or incomplete
        Guessed, // valid, but another reading of some byte would be valid too
        Solved
    }

    public class VMMethod
    {
        public VMMethod(int methodKey)
        {
            MethodKey = methodKey;
            MethodBody = new VMBody(this);
        }

        public MethodDefinition Parent { get; set; }
        public int MethodKey { get; set; }
        public VMBody MethodBody { get; set; }
        public CilMethodBody RecompiledBody { get; set; }

        // Set when the VM record could not be decoded; the body is then empty.
        public string DecodeError { get; set; }

        // Stack problems found in the recompiled body, or null when it was not checked.
        public int? CilIssueCount { get; set; }
        public int? DnlibIssueCount { get; set; }

        public VMMethodStatus Status { get; set; } = VMMethodStatus.Unsolved;
        public string StatusReason { get; set; }

        // The method still has the body that the protection runs, not the rebuilt one.
        public bool KeepsProtectedBody { get; set; }
    }

    public class VMBody
    {
        public VMBody(VMMethod Parent)
        {
            this.Parent = Parent;
            Instructions = new List<VMInstruction>();
            Locals = new List<ITypeDescriptor>();
            ExceptionHandlers = new List<VMExceptionHandler>();
        }

        public VMMethod Parent { get; set; }
        public IList<VMInstruction> Instructions { get; set; }
        public IList<ITypeDescriptor> Locals { get; set; }
        public IList<VMExceptionHandler> ExceptionHandlers { get; set; }
    }
}
