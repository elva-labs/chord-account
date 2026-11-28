# Deploying

The Deploy workflow is the only way this service is deployed. It runs when CI has passed on `main`, and when started by hand from the Actions tab. Until the three required variables below are set, every job in it is skipped and the run succeeds without touching AWS.

A run builds the sync API as a static musl binary and the issuer with Native AOT, both on an arm64 runner, then deploys the edge stack and the main stack with the CDK. The design's deployment section says what each stack holds.

## What the AWS account needs

- **A public Route 53 hosted zone** for the domain the service runs on, or for a domain it is under. The main stack adds the domain's records to it, and the edge stack validates the certificate through it.
- **The GitHub OIDC provider**, `token.actions.githubusercontent.com`, with the audience `sts.amazonaws.com`.
- **A deploy role** that the provider can assume, described below.
- **The CDK bootstrap**, in both `us-east-1` and `eu-north-1`. The workflow does this when started by hand with the bootstrap option ticked.

### The deploy role

Its trust policy lets only this repository's `prod` environment assume it:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Federated": "arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com" },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:elva-labs/chord-account:environment:prod"
        }
      }
    }
  ]
}
```

To deploy, it needs only to assume the roles the CDK bootstrap creates, and to store the GitHub App's client secret:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::<account>:role/cdk-hnb659fds-*"
    },
    {
      "Effect": "Allow",
      "Action": ["secretsmanager:DescribeSecret", "secretsmanager:PutSecretValue"],
      "Resource": "arn:aws:secretsmanager:eu-north-1:<account>:secret:chord-account/github-app-client-secret-*"
    }
  ]
}
```

Bootstrapping creates IAM roles, an S3 bucket and an ECR repository, which this policy does not allow. For the one bootstrap run, attach `AdministratorAccess` to the role as well, and detach it once the run has passed.

## What the repository needs

An environment named `prod`, limited to the `main` branch under its deployment branch rules. Add a required reviewer to it. The workflow deploys with `--require-approval never`, so CDK applies changes to IAM policies and security groups without asking, and the reviewer on the environment is the only person who sees a deploy before it happens.

Repository variables, set under Settings, Secrets and variables, Actions, on the Variables tab. They are repository variables rather than `prod` environment variables because the workflow reads them to decide whether to run at all, before any job has an environment.

| Variable | Required | Value |
| --- | --- | --- |
| `AWS_DEPLOY_ROLE_ARN` | yes | The deploy role's ARN. |
| `AWS_ACCOUNT_ID` | yes | The 12-digit AWS account id. |
| `ACCOUNT_DOMAIN` | yes | The domain the service runs on, such as `account.example.com`. |
| `ACCOUNT_HOSTED_ZONE` | no | The hosted zone's name, when it is a parent of the domain. It defaults to the domain. |
| `GH_APP_CLIENT_ID` | no | The GitHub App's client id. Sign-in with GitHub needs it. |

One secret, on the `prod` environment:

| Secret | Value |
| --- | --- |
| `GH_APP_CLIENT_SECRET` | A client secret of the GitHub App. |

The CDK app receives the domain, the hosted zone and the client id as context values named `domain`, `hostedZone` and `githubClientId`. The client secret never passes through the CDK or CloudFormation. The main stack creates an empty Secrets Manager secret named `chord-account/github-app-client-secret`, and after each deploy the workflow writes the environment secret into it. When that secret does not exist yet, the step is skipped.

## The GitHub App

Sign-in uses a GitHub App with no permissions. Its callback URL is `https://<domain>/auth/github/callback`, it requests no user permissions, it has no webhook, and "Request user authorization (OAuth) during installation" is off. Its client id goes in `GH_APP_CLIENT_ID`, and a client secret generated for it goes in `GH_APP_CLIENT_SECRET`.

## The first deploy

1. Create the hosted zone, the OIDC provider, the deploy role with `AdministratorAccess` attached, and the GitHub App.
2. Create the `prod` environment and set the variables and the secret above.
3. Start the Deploy workflow by hand with the bootstrap option ticked. It bootstraps both regions and then deploys.
4. Detach `AdministratorAccess` from the deploy role.

Every later push to `main` that passes CI deploys.
