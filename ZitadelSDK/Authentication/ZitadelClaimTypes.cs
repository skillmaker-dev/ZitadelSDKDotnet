namespace ZitadelSDK.Authentication;

/// <summary>
/// Provides ZITADEL-specific claim type constants.
/// </summary>
public static class ZitadelClaimTypes
{
    /// <summary>
    /// The claim type for organization roles.
    /// </summary>
    public const string OrganizationRolePrefix = "urn:zitadel:iam:org:project:role:";

    /// <summary>
    /// The claim type for roles.
    /// </summary>
    public const string Role = "urn:zitadel:iam:org:project:roles";

    /// <summary>
    /// The claim type for project roles.
    /// </summary>
    public const string ProjectRoles = "urn:zitadel:iam:org:project:roles";

    /// <summary>
    /// The claim type for user ID (the standard OIDC subject claim).
    /// </summary>
    public const string UserId = "sub";

    /// <summary>
    /// The claim type for the ID of the organization the user belongs to.
    /// ZITADEL only sends it when the "urn:zitadel:iam:user:resourceowner" scope is requested.
    /// </summary>
    public const string OrganizationId = "urn:zitadel:iam:user:resourceowner:id";

    /// <summary>
    /// The claim type for project ID.
    /// </summary>
    public const string ProjectId = "urn:zitadel:iam:org:project:id";

    /// <summary>
    /// Creates the claim type that holds the roles of a specific project.
    /// </summary>
    /// <param name="projectId">The project ID.</param>
    /// <returns>The formatted claim type.</returns>
    public static string ProjectRolesFor(string projectId)
    {
        return $"urn:zitadel:iam:org:project:{projectId}:roles";
    }

    /// <summary>
    /// Creates an organization-specific role claim type.
    /// </summary>
    /// <param name="organizationId">The organization ID.</param>
    /// <returns>The formatted claim type.</returns>
    public static string OrganizationRole(string organizationId)
    {
        return $"{OrganizationRolePrefix}{organizationId}";
    }
}
