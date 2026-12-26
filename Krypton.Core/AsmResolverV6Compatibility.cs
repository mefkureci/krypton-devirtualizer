using AsmResolver.DotNet.Signatures;

namespace AsmResolver.DotNet
{
    // AsmResolver 6 needs an explicit RuntimeContext and throws when a reference cannot
    // be resolved. Protected samples routinely miss dependencies, so these helpers keep
    // the v5 contract the pipeline relies on: unresolved means null / "reference type".
    public static class KryptonAsmResolverV6Compatibility
    {
        public static MethodDefinition Resolve(this IMethodDescriptor descriptor)
        {
            return descriptor != null && descriptor.TryResolve(GetRuntimeContext(descriptor), out var definition)
                ? definition
                : null;
        }

        public static FieldDefinition Resolve(this IFieldDescriptor descriptor)
        {
            return descriptor != null && descriptor.TryResolve(GetRuntimeContext(descriptor), out var definition)
                ? definition
                : null;
        }

        public static TypeDefinition Resolve(this ITypeDescriptor descriptor)
        {
            return descriptor != null && descriptor.TryResolve(GetRuntimeContext(descriptor), out var definition)
                ? definition
                : null;
        }

        public static IMemberDefinition Resolve(this MemberReference reference)
        {
            return reference != null && reference.TryResolve(GetRuntimeContext(reference), out var definition)
                ? definition
                : null;
        }

        public static TypeSignature ToTypeSignature(this ITypeDescriptor descriptor)
        {
            switch (descriptor)
            {
                case null:
                    return null;
                case TypeSignature signature:
                    return signature;
                case ITypeDefOrRef type:
                    return type.ToTypeSignature(type.IsValueTypeOrDefault());
                default:
                    return descriptor.ToTypeSignature(GetRuntimeContext(descriptor));
            }
        }

        public static bool IsValueTypeOrDefault(this ITypeDescriptor descriptor)
        {
            return descriptor?.TryGetIsValueType(GetRuntimeContext(descriptor)) ?? false;
        }

        // AsmResolver 6 throws if the body already belongs to a method, even to this one.
        public static void SetBody(this MethodDefinition method, Code.Cil.CilMethodBody body)
        {
            if (ReferenceEquals(method.CilMethodBody, body))
                return;
            if (body?.Owner != null)
                body.Owner.CilMethodBody = null;
            method.CilMethodBody = body;
        }

        private static RuntimeContext GetRuntimeContext(IMemberDescriptor descriptor)
        {
            return (descriptor as IModuleProvider)?.ContextModule?.RuntimeContext;
        }
    }
}
