using Amazon.CDK;
using Chord.Account.Infra;

// Two stacks: the edge stack in us-east-1, where CloudFront requires its certificate and its web ACL, and the
// main stack in eu-north-1 with everything else. The design's deployment section says what each holds. Every synth
// checks the templates it produced and fails when one breaks what Checks asserts.
var app = new App();
var settings = Settings.From(app);

var edge = new EdgeStack(app, settings.EdgeStackName, settings, new StackProps
{
    Env = new Amazon.CDK.Environment { Account = settings.Account, Region = Settings.EdgeRegion },
    CrossRegionReferences = true,
    Description = "Chord account: the certificate and web ACL CloudFront uses",
});

var main = new MainStack(app, settings.MainStackName, settings, edge, new StackProps
{
    Env = new Amazon.CDK.Environment { Account = settings.Account, Region = Settings.MainRegion },
    CrossRegionReferences = true,
    Description = "Chord account: the issuer, the sync API, their storage and the pages",
});

if (settings.RelaySpike)
{
    _ = new RelaySpikeStack(app, settings.RelaySpikeStackName, settings, main, new StackProps
    {
        Env = new Amazon.CDK.Environment { Account = settings.Account, Region = Settings.MainRegion },
        Description = "Chord relay spike: IoT Core with a custom authorizer (throwaway)",
    });
}

Checks.Run(app.Synth(), settings);
