namespace Chord.Account.Infra;

/// <summary>
/// A stage's Firebase project, which phones of that stage's app register with and its notification sender sends
/// through. A stage without one has no queue and no sender, and cannot turn notifications on.
/// </summary>
/// <param name="Project">The project's id.</param>
/// <param name="Audience">The workload identity provider that trusts the stage's sender role.</param>
/// <param name="ServiceAccount">The service account messages are sent as.</param>
/// <param name="Environment">Which of the app's builds registers with it, as the wire names it.</param>
internal sealed record Firebase(string Project, string Audience, string ServiceAccount, string Environment)
{
    public static Firebase? Of(string stage, string? provider, string? deployer)
    {
        if (stage == "dev")
        {
            return Create("chord-dev-30fd8", "93345804309", "dev");
        }

        if (stage != Settings.Production || provider is null || deployer is null)
        {
            return null;
        }

        const string project = "chord-prod-32e67";
        if (deployer != $"tofu-deployer@{project}.iam.gserviceaccount.com"
            || provider.Split('/') is not ["projects", var number, "locations", "global",
                "workloadIdentityPools", "github", "providers", "chord-account"]
            || number.Length == 0 || !number.All(char.IsAsciiDigit))
        {
            throw new InvalidOperationException("The Google provider and deployer must name the production bootstrap.");
        }

        return Create(project, number, "production");
    }

    private static Firebase Create(string project, string number, string environment) => new(
        project,
        $"//iam.googleapis.com/projects/{number}/locations/global/workloadIdentityPools/chord-account/providers/aws-lambda",
        $"fcm-sender@{project}.iam.gserviceaccount.com",
        environment);
}
