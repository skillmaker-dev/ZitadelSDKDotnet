using Microsoft.Extensions.Logging;
using System.Security.Claims;
using System.Text.Json;

namespace ZitadelSDK.Authentication;

/// <summary>
/// Turns ZITADEL's role claims into standard role claims and organization-specific role claims.
/// </summary>
internal static class ZitadelRoleMapper
{
    /// <summary>
    /// Gets the claim to read roles from. An explicitly configured claim type wins over the project ID.
    /// </summary>
    public static string GetRoleClaimType(string roleClaimType, string? projectId)
    {
        return roleClaimType == ZitadelClaimTypes.ProjectRoles && !string.IsNullOrWhiteSpace(projectId)
            ? ZitadelClaimTypes.ProjectRolesFor(projectId)
            : roleClaimType;
    }

    public static void AddRoles(ClaimsPrincipal? principal, string roleClaimType, string? issuer, ILogger logger)
    {
        if (principal is null)
        {
            return;
        }

        var claims = new List<Claim>();
        foreach (var roleClaim in principal.FindAll(roleClaimType))
        {
            try
            {
                // ZITADEL role structure: {"role-key": {"org-id": "org-domain"}}
                var roles = JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, string>>>(roleClaim.Value) ?? [];

                foreach (var (role, organizations) in roles)
                {
                    claims.AddRange(organizations.Keys.Select(organizationId =>
                        CreateClaim(ZitadelClaimTypes.OrganizationRole(organizationId), role)));
                    claims.Add(CreateClaim(ClaimTypes.Role, role));
                }
            }
            catch (JsonException exception)
            {
                logger.LogWarning(exception, "Failed to parse ZITADEL role claim: {ClaimValue}", roleClaim.Value);
            }
        }

        if (claims.Count != 0)
        {
            principal.AddIdentity(new ClaimsIdentity(claims));
        }

        Claim CreateClaim(string type, string value) => new(type, value, ClaimValueTypes.String, issuer);
    }
}
