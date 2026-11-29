using Amazon.CDK;

// Two stacks: the edge stack in us-east-1, where CloudFront requires its certificate and its web ACL, and the
// main stack in eu-north-1 with everything else. The design's deployment section says what each holds. The Deploy
// workflow publishes the functions into ../out before it synthesises, and passes the domain as -c domain=<name>.
var app = new App();
var account = System.Environment.GetEnvironmentVariable("CDK_DEFAULT_ACCOUNT");

_ = new Stack(app, "ChordAccountEdge", new StackProps
{
    Env = new Amazon.CDK.Environment { Account = account, Region = "us-east-1" },
    Description = "Chord account: the certificate and web ACL CloudFront uses",
});

_ = new Stack(app, "ChordAccount", new StackProps
{
    Env = new Amazon.CDK.Environment { Account = account, Region = "eu-north-1" },
    Description = "Chord account: the issuer, the sync API, their storage and the pages",
});

app.Synth();
