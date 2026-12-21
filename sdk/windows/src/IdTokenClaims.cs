namespace Xid.Windows;

internal sealed class IdTokenClaims
{
    public required string Sub { get; init; }
    public string? Email { get; init; }
    public bool? EmailVerified { get; init; }
    public string? Name { get; init; }
    public string? Picture { get; init; }
    public long Exp { get; init; }
    public string? Iss { get; init; }
}
