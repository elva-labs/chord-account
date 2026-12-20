using Amazon.CDK;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Logs;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// One of the service's functions, with a role that holds writing to its own log group and nothing else until
/// the stack adds to it. A function given the role of another runs as that role, which may also write its log.
/// </summary>
internal sealed class ServiceFunction : Construct
{
    public ServiceFunction(Construct scope, string id, ServiceFunctionProps props)
        : base(scope, id)
    {
        var logs = new LogGroup(this, "Logs", new LogGroupProps
        {
            Retention = RetentionDays.ONE_MONTH,
            RemovalPolicy = RemovalPolicy.DESTROY,
        });
        Logs = logs;
        Role = props.Role ?? new Role(this, "Role", new RoleProps
        {
            AssumedBy = new ServicePrincipal("lambda.amazonaws.com"),
            RoleName = props.RoleName,
        });
        logs.GrantWrite(Role);

        Function = new Function(this, "Function", new FunctionProps
        {
            FunctionName = props.FunctionName,
            Description = props.Description,
            Runtime = Runtime.PROVIDED_AL2023,
            Architecture = Architecture.ARM_64,
            Handler = "bootstrap",
            Code = Code.FromAsset(props.CodePath),
            MemorySize = props.MemorySize,
            Timeout = props.Timeout,
            ReservedConcurrentExecutions = props.ReservedConcurrency,
            Environment = props.Environment,
            LogGroup = logs,
            Role = Role,
        });
    }

    public Role Role { get; }

    public LogGroup Logs { get; }

    public Function Function { get; }

    public void Allow(string[] actions, string[] resources, Dictionary<string, object>? conditions = null) =>
        Role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = actions,
            Resources = resources,
            Conditions = conditions,
        }));
}

internal sealed record ServiceFunctionProps(
    string Description,
    string CodePath,
    int MemorySize,
    Duration Timeout,
    int? ReservedConcurrency,
    Dictionary<string, string> Environment,
    string? RoleName = null,
    string? FunctionName = null,
    Role? Role = null);
