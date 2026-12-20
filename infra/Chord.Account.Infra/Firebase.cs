namespace Chord.Account.Infra;

/// <summary>
/// A stage's Firebase project, which phones of that stage's app register with and its notification sender sends
/// through. Only the dev stage has one: <c>docs/push-proof.md</c> says what was made in it, and <c>infra/google</c> what
/// OpenTofu keeps there. A stage without one has no queue and no sender, and cannot turn notifications on.
/// </summary>
/// <param name="Project">The project's id.</param>
/// <param name="Audience">The workload identity provider that trusts the stage's sender role.</param>
/// <param name="ServiceAccount">The service account messages are sent as.</param>
/// <param name="Environment">Which of the app's builds registers with it, as the wire names it.</param>
internal sealed record Firebase(string Project, string Audience, string ServiceAccount, string Environment)
{
    public static Firebase? Of(string stage) => stage switch
    {
        "dev" => new Firebase(
            "chord-dev-30fd8",
            "//iam.googleapis.com/projects/93345804309/locations/global/workloadIdentityPools/chord-account/providers/aws-lambda",
            "fcm-sender@chord-dev-30fd8.iam.gserviceaccount.com",
            "dev"),
        _ => null,
    };
}
