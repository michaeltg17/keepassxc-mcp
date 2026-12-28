namespace KeePassXC.MCP.Infra;

/// <summary>A secret entry value, valid by construction (parse, don't validate): non-empty
/// and single-line, because the value travels to keepassxc-cli via the stdin line protocol.
///
/// Deliberately NOT a record — records auto-generate a ToString that prints every field,
/// which would leak the value into any log or debug dump. This type has nowhere to print
/// one: ToString says only that a Secret is here. It used to add the value's length, and a
/// length is a fact about the value — one that gets quoted out of a log line or a terminal
/// screenshot long after the value itself has been rotated away (SECURITY.md invariant 11).
///
/// Reveal() is the single place a Secret becomes a plain
/// string again (the stdin/CLI boundary), so "where do secret strings exist in this
/// process?" is one grep for Reveal() and nothing else.
///
/// Scope: entry values on the F1–F3/F10 flows only. Vault/staging passwords have a
/// different lifecycle and trust role (SPEC/SECURITY), so they stay config strings.</summary>
internal sealed class Secret
{
    private readonly string _value;

    public Secret(string value)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException("the secret value must not be empty.", nameof(value));
        if (value.Contains('\r', StringComparison.Ordinal) || value.Contains('\n', StringComparison.Ordinal))
            throw new ArgumentException("the secret value must be a single line (no newlines) - it travels via stdin line protocol.", nameof(value));
        _value = value;
    }

    /// <summary>The ONLY way the value leaves as a plain string: the stdin/CLI boundary.</summary>
    public string Reveal() => _value;

    /// <summary>Total redaction: not the value, not its length, not a hash of it. Anything derived
    /// from the value can be quoted out of a log, a receipt or a stored record after the value
    /// itself has been rotated away, and none of it can be checked again from here.</summary>
    public override string ToString() => "Secret([redacted])";
}
