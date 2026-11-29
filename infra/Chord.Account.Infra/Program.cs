using Amazon.CDK;
using Chord.Account.Infra;

var app = new App();
var settings = Settings.From(app);

_ = new EdgeStack(app, "ChordAccountEdge", settings, new StackProps
{
    Env = new Amazon.CDK.Environment { Account = settings.Account, Region = Settings.EdgeRegion },
    CrossRegionReferences = true,
    Description = "Chord account: the certificate and web ACL CloudFront uses",
});

app.Synth();
