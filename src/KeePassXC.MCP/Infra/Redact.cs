namespace KeePassXC.MCP.Infra;

/// <summary>Log/output redaction filter. Any message leaving this process for logs or
/// error text passes through here first; password-shaped values (known secrets) are
/// replaced. Belt-and-braces: the design never puts secrets into messages in the first place.</summary>
internal static class Redact
{
    /// <summary>What a masked value reads as, wherever it appears (SPEC.md E2). A constant so a test
    /// can assert the masking happened without copying the literal.</summary>
    public const string Marker = "[REDACTED]";

    public static string Apply(string? message, IReadOnlyList<string> secrets)
    {
        if (string.IsNullOrEmpty(message)) return message ?? "";
        var result = message;
        foreach (var secret in secrets)
        {
            if (!string.IsNullOrEmpty(secret))
                result = result.Replace(secret, Marker, StringComparison.Ordinal);
        }
        return result;
    }
}
