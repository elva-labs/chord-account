# Deploying

Production is deployed only by the Deploy workflow, and the [dev stage](#the-dev-stage), which has an AWS account of its own, by the Deploy dev workflow. [Release relay](#chords-own-relay) also installs the dev relay package. The Deploy workflow runs when CI has passed on `main`, and when started by hand from the Actions tab. Until `AWS_DEPLOY_ROLE_ARN`, `AWS_ACCOUNT_ID` and `ACCOUNT_DOMAIN` are set, every job in it is skipped and the run succeeds without touching AWS. A run that deploys also needs `GH_APP_CLIENT_ID`.

A run builds the sync API as a static musl binary and the issuer with Native AOT, both on an arm64 runner, then deploys the edge stack and the main stack with the CDK. The design's deployment section says what each stack holds.

## What the AWS account needs

- **A public Route 53 hosted zone** for the domain the service runs on, or for a domain it is under. The main stack adds the domain's records to it, and the edge stack validates the certificate through it. It must hold no A or AAAA record for the domain already, or the first deploy fails.
- **The GitHub OIDC provider**, `token.actions.githubusercontent.com`, with the audience `sts.amazonaws.com`.
- **A deploy role** that the provider can assume, described below.
- **The CDK bootstrap**, in both `us-east-1` and `eu-north-1`. The workflow does this when started by hand with the bootstrap option ticked.
- **A Lambda concurrency limit of at least 181** in `eu-north-1`, only when `RESERVE_CONCURRENCY` is `true`. The four functions then reserve 81, and AWS keeps 100 unreserved. A new account may have a lower limit, which is raised through Service Quotas. With the variable unset and Chord’s own relay disabled, the stack needs no reservation. See [Reserved concurrency](#reserved-concurrency) for the limit with the relay enabled.

### The deploy role

Its trust policy lets only one environment of this repository assume it, `prod` in production's account and `dev` in the dev stage's:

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
          "token.actions.githubusercontent.com:sub": "repo:elva-labs@<owner id>/chord-account@<repository id>:environment:prod"
        }
      }
    }
  ]
}
```

The subject carries the owner's and the repository's numeric ids, because GitHub issues tokens with an immutable subject for a repository created after 15 July 2026; a policy that names them without ids matches nothing, and the role cannot be assumed. `gh api repos/elva-labs/chord-account/actions/oidc/customization/sub` gives the prefix as GitHub sends it, to which `:environment:prod`, or `:environment:dev` in the dev stage's account, is added.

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

Each stage's deploy role also applies `infra/google`, which keeps its state in the stage's bucket `chord-account-<stage>-tofu-state`. The role's own policy does not name the bucket: the bucket's policy grants the role, in the same account, `s3:GetObject` and `s3:PutObject` on the state object, the same and `s3:DeleteObject` on its lock file, and `s3:ListBucket` on the bucket, which holds nothing else. The CDK app takes the role's ARN from the context value `deployRole`, which both deploy workflows set from `AWS_DEPLOY_ROLE_ARN`. Synthesised without it, the bucket has no such grant, and the workflow's Google job fails at `tofu init`.

Bootstrapping creates IAM roles, an S3 bucket and an ECR repository, which this policy does not allow. For the one bootstrap run, attach `AdministratorAccess` to the role as well, and detach it once the run has passed.

## What the repository needs

An environment named `prod`, limited to the `main` branch under its deployment branch rules. It has no required reviewer. The workflow deploys with `--require-approval never`, so CDK applies changes to IAM policies and security groups without asking, and nobody sees a deploy before it happens: what stands between a change and production is CI passing on `main`, and the checks the CDK app runs on its own templates at synthesis, which fail the deploy when a template is not what they require.

Repository variables, set under Settings, Secrets and variables, Actions, on the Variables tab. They are repository variables rather than `prod` environment variables because the workflow reads them to decide whether to run at all, before any job has an environment.

| Variable | Required | Value |
| --- | --- | --- |
| `AWS_DEPLOY_ROLE_ARN` | yes | The deploy role's ARN. |
| `AWS_ACCOUNT_ID` | yes | The 12-digit AWS account id. |
| `ACCOUNT_DOMAIN` | yes | The domain the service runs on, such as `account.example.com`. |
| `ACCOUNT_HOSTED_ZONE` | no | The hosted zone's name, when it is a parent of the domain. It defaults to the domain. |
| `GH_APP_CLIENT_ID` | yes | The GitHub App's client id. The CDK app refuses a domain without it. |
| `RESERVE_CONCURRENCY` | no | `true` makes the four functions reserve concurrency, which needs an account limit of at least 181 in `eu-north-1`. Unset, empty or `false`, they reserve none. |
| `RELAY_ACCOUNTS`, `NOTIFICATION_ACCOUNTS`, `MESSAGE_ACCOUNTS` | no | Set a variable to `*` to enable that feature for every account. Leave both the variable and secret empty to disable it for everyone. Put a list of account ids in the corresponding secret below. |
| `OWN_RELAY` | no | Set to `true` in the stage environment to install [Chord’s relay](#chords-own-relay). Defaults to false. |
| `FIRST_TICKET_CHORD_VERSION` | no | Production’s independent record of the first published Chord version that sends relay tickets. See [production rollout](#production-rollout). |
| `MIN_RELAY_CHORD_VERSION` | no | The minimum Chord version for both relays in this environment. Defaults to `0.0.0`. |
| `ROTATION_DEVICE_PROOF` | no | Set to `true` in the second deploy of [rotation device proofs](#rotation-device-proofs). |
| `RELAY_TICKETS` | no | Set to `true` after provisioning the stage’s [relay ticket key](design.md#relay-tickets). |
| `REQUIRE_RELAY_TICKETS` | no | Set to `true` to refuse access tokens on both relays. Requires `RELAY_TICKETS`. |

The optional [APNs settings](#setting-up-apns) belong on the environment of the stage that sends alerts. The two optional Google variables belong on the `prod` environment. [Setting up production Firebase](#setting-up-production-firebase) gives their values.

Secrets, on the `prod` environment:

| Secret | Value |
| --- | --- |
| `GH_APP_CLIENT_SECRET` | A client secret of the GitHub App. |
| `RELAY_ACCOUNTS`, `NOTIFICATION_ACCOUNTS`, `MESSAGE_ACCOUNTS` | Optional comma-separated account ids for the relay, [notifications](#notifications) and [mailbox](design.md#messages) respectively. A secret takes precedence over the variable. |
| `OWN_RELAY_ACCOUNTS` | On each stage, the owner’s account id, up to 32 comma-separated ids without spaces, or `*` for all eligible accounts. Required for a manual move to own. |
| `ALARM_EMAIL` | The stage address for [alarm mail](#alarm-mail). |
| `AWS_ACCOUNT_ID` | Same text as the stage variable. GitHub masks this value even in role and resource names printed before sign-in. |

GitHub includes job variables in public logs. Move account lists and the alarm address on both stages from variables to environment secrets of the same names before deploying. Deploy stops when a personal value is configured only as a variable.

The CDK app receives the domain, the hosted zone and the client id as context values named `domain`, `hostedZone` and `githubClientId`. A fourth, `reserveConcurrency`, is `true` or `false` and is `false` when not given. A fifth, `minChordVersion`, sets the oldest Chord that may sync. `cdk.json` sets it to `1.0.0-beta.20`, the first Chord built with wire 0.2.1, and the workflow does not pass it; it is `0.0.0` when given nowhere. A sixth, `stage`, names the deployment and is `prod` when not given; [the dev stage](#the-dev-stage) says what it changes. [The relay](#the-relay) has context values of its own. Without `domain`, `npx cdk synth` uses a placeholder domain and stand-ins for the functions, so it needs nothing built. The client secret never passes through the CDK or CloudFormation. The main stack creates an empty Secrets Manager secret named `chord-account/github-app-client-secret`, and after each deploy the workflow writes the environment secret into it. When that secret does not exist yet, the step is skipped.

### Alarm mail

Each stage sends mail through its own `BudgetTopic` in the edge stack in us-east-1. Set `ALARM_EMAIL` in each GitHub environment before merging. Leave the confirmed production value unchanged because CDK uses it in the subscription identity. No shared secret or deployment order is required. After merge, **Deploy** runs for production and **Deploy dev** runs by hand. The first dev deployment creates one subscription. Confirm that email within 48 hours. The check fails until confirmation. Rerun **Check alarm mail** after confirming.

The check runs after each deployment and for both stages every Monday. It verifies the stage address, the forwarder subscription and invoke permission on all three alarm topics in eu-north-1 and both budget inputs in us-east-1. It warns about other email subscriptions, including pending ones, without printing their addresses. Check SNS for duplicates. From main choose **renew** for the affected stage to request another confirmation only when missing. A deployment never renews it. Choose **test** once per stage and check for a message headed `[production] TEST` or `[dev] TEST`. It travels through the relay topic and forwarder and tries the model within the daily allowance. An accepted publish cannot establish receipt.

The forwarder skips an alarm’s first move from `INSUFFICIENT_DATA` to `OK`. It sends the recovery mail when the previous state is `ALARM`, missing or unknown.

The forwarder runs in us-east-1 and calls [Amazon Ergo 1.0](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html) through Bedrock Converse in Stockholm. **Alarm figures without user data may be processed outside the EU.** Only [alarm mail](design.md#alarm-mail) uses this exception. Stockholm supports this model through [global inference](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html). The forwarder role may invoke the stage’s Stockholm profile and its two foundation model resources in Stockholm and without a region. Both model grants require that profile. Amazon models [need no Marketplace subscription](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access-product-ids.html). Keep invocation logging off.

Ergo always reasons at fixed effort. Selecting low effort has no effect and disabling reasoning fails. The output limit of 8,192 tokens includes reasoning. The prompt asks for JSON. The forwarder ignores reasoning blocks and validates the final answer locally. A call allows 400 ms to connect and 25 seconds to read the reply, with no SDK retry. The function timeout is 60 seconds. On fallback the log contains one reason word, with AWS’s error code before `error`, and the plain mail ends with the reason in parentheses. The possible reasons are `timeout`, `throttled`, `invalid`, `refused`, `capped` and `error`. See [alarm mail costs](costs.md#alarm-mail) for the daily limit.

Look in CloudWatch in eu-north-1 for individual alarms and their current state. The stage’s `chord-account-forward` alarm (with `-dev` on dev) sends directly to the central topic on errors, throttling, dropped events or new messages sent to the dead-letter queue. Retained messages do not keep the alarm active. This bypasses both Lambda and Bedrock, including when dev reaches its ten concurrent executions or the publish grant is wrong. Lambda retries function errors twice and retries throttled events from its asynchronous queue. Inspect the 14-day dead-letter queue, verify the grant and test again. A missing invoke grant can prevent an event reaching Lambda at all. Check SNS delivery failures and the Lambda policy when a test is missing. Enable GitHub notifications for failed checks because a missing subscription also silences the delivery alarm.

### Reserved concurrency

With `RESERVE_CONCURRENCY` set to `true`, the issuer reserves 20 concurrent executions, the sync API 50, the sweep 1 and the relay's authorizer 10. The device code prune and the inbox worker reserve none. A reservation is a ceiling for the function and is taken out of the account's pool for the others, so a flood on one function cannot starve the rest, and the cost of a flood is bounded. Without it these functions share the account's concurrency limit, and a flood on one can use it up and throttle the others. Turning the variable on or off changes the functions at the next deploy. To turn it on, the account's limit has to be at least 181, because AWS keeps 100 unreserved; a deploy with a lower limit fails when Lambda rejects the reservation.

The check uses a separate setting, `RESERVE_RELAY_CHECK` (CDK `reserveRelayCheck`). It defaults to true in production and false elsewhere. Production requires the reservation with `ownRelay`. When the check exists and its reservation is on it reserves ten executions. The account then needs a concurrency limit of at least 110 with `RESERVE_CONCURRENCY` off or 191 with it on.

### Rotation device proofs

Roll out [rotation device proofs](design.md#a-new-account-key) separately in each stage. First deploy with `ROTATION_DEVICE_PROOF` unset or `false`. Wait for all instances of the old API to drain. Set the stage variable to `true` and deploy again so the device list advertises support. Before rolling back to a version that drops proofs, clear the variable, deploy the current version and wait for instances advertising support to drain.

### Relay tickets

With Chord’s relay enabled, Release relay creates the ticket key on first install, even with tickets disabled. Enable issuance only after that succeeds. Select `rotate_ticket` for routine rotation. After SSH closes, the workflow stages the new key for 15 minutes, swaps keys and keeps the old key for 30 minutes. Ordinary releases leave existing keys alone. After interruption, request rotation to clear the overlap safely over 30 minutes. That run stops after clearing it. Request rotation again for a fresh key.

The stage’s SecureString `/chord-account/<stage>/relay/ticket` holds a JSON object with `current` and optionally `previous`. Each value is 32 independent random bytes encoded in standard base64. Only the key separates stages. Never copy a key between stages or reuse it for another purpose. See [relay tickets](design.md#relay-tickets) for routine rotation.

Follow the [production rollout](#production-rollout) for the order of the ticket settings. Older apps ignore the ticket and send their access token to the advertised host before the broker can refuse them. Requiring tickets cuts off older apps on both brokers. They receive `upgrade_required` and the IoT host.

For a leaked signing key, run Release relay on the affected stage with `replace_ticket`. This takes precedence over both rotation options, replaces `current` immediately and drops `previous` without waiting for a package build, SSH or a confirmed mail subscription. Also replace the key this way when moving to IoT Core because Chord’s relay was compromised. Captured tickets work at either broker once the switch permits it. Checks stop accepting old tickets as their caches refresh, normally within a minute and within 15 minutes during an outage.

### Chord’s own relay

Use `main` for Deploy, Deploy dev, Release relay, Relay switch, Relay probe and Relay drill. Choose `prod` for production and `dev` for dev. Each environment allows only `main`, with CI checks and no required reviewer. The stage’s `OWN_RELAY` setting installs the machine, certificate, alarms and monitor. A new [switch](own-relay.md#moving-the-stage) starts on IoT Core.

Keep `RELAY_ACCOUNTS` as the eligibility setting for both brokers. Relay switch reads the environment secret `OWN_RELAY_ACCOUNTS` only when selecting `own`. It validates each id and sends only account digests or `*` to the monitor. Missing or invalid input stops the move. The writer saves the selection with the destination in one conditional update. An automatic return keeps that selection. To change it, update the secret and select `own` again. Never put ids into workflow inputs or variables.

#### Dev rehearsal

Run Deploy dev with `OWN_RELAY=true` and set the dev environment secret `OWN_RELAY_ACCOUNTS` before selecting own. Keep `RESERVE_RELAY_CHECK` false on dev while its concurrency quota is ten. Test [alarm mail](#alarm-mail) and run Relay probe. Wait 20 minutes after installation for existing IoT connections to refresh into the grant list before moving any accounts. Try the steps below on dev first, including the owner-only selection, the move to all eligible accounts and rollback. Dev allows switching before ticket enforcement to test the transition.

Relay drill interrupts a live stage and blocks deployments to it for about 40 minutes, including urgent fixes. Start on own with a healthy relay and no automatic move that UTC day. Choose `server` to stop the service for 150 seconds or `check` to block outbound HTTPS over IPv4 and IPv6 for the service user for 240 seconds. The host schedules recovery first. The workflow observes the automatic move to IoT and return after 30 healthy minutes, then runs Relay probe. Check the emails, session recovery on both carriers and removal cutoff separately. Run the other fault on another UTC day. To abort the return, select `iot` in Relay switch. Cancelling the drill alone does not stop the monitor.

#### Production rollout

1. **Check dev.** Require every [load step](own-relay.md#measuring-on-dev) within its limits, no cross-account delivery, a stable two hours at 1,900 connections, both drills, mail on each move, removal within a minute and measured costs for one and 100 active users within [estimates](costs.md#a-relay-on-lightsail). Verify released desktop, headless and phone clients follow host changes and use tickets through renewals. Keep production off until all pass.
2. **Update the privacy page.** In the same change that enables `OWN_RELAY` in production, add this sentence under “Your machines and phones” in `pages/privacy.html` and verify it is published before the first grants are recorded. “Each connection or permission refresh on AWS IoT Core creates a record for switching relays (your device id, a hash of your account id and an expiry time 20 minutes later) that survives account deletion, can take a few more days to clear and stays in database backups for 35 days after removal.” Keep the notice through the retention period if you roll back.
3. **Install on IoT.** Check [quotas](#reserved-concurrency), room for a replacement instance and the `chord-cost` billing tag. Set `OWN_RELAY=true` and `RESERVE_CONCURRENCY=true` in `prod`. Run Deploy with rebuild off. Verify mail, successful release, probe, minute checks and no open SSH port. Allow 20 minutes for existing IoT connections to refresh into the grant list. To remove the installation, hold `iot` first, then clear `OWN_RELAY` and deploy.
4. **Issue tickets.** Enable only `RELAY_TICKETS` and deploy. Verify ticket use on IoT and no fallback alarm. Never log the discovery response. To revert, clear the flag and deploy.
5. **Require tickets.** Record the first verified ticket release without the leading `v` in `FIRST_TICKET_CHORD_VERSION`. Use the published version, never a forecast. The writer and synthesis accept stable versions and numbered betas after beta.42. The owner verifies which release first shipped tickets. Set `MIN_RELAY_CHORD_VERSION` to that exact value and `REQUIRE_RELAY_TICKETS=true`. Deploy separately so issuance precedes enforcement. Verify an old client gets the IoT host and an upgrade request, and a current one renews on IoT. To revert, select `iot`, clear the requirement and restore the old minimum in one deployment.
6. **Move the owner.** Set `OWN_RELAY_ACCOUNTS` to the owner’s eligible account alone. Run Relay switch with `prod` and `own`. The first selection must contain one account. Verify the owner reconnects on both carriers, a different eligible account stays on IoT, the drain finishes and mail arrives. Select `iot` for immediate rollback.
7. **Expand.** After several quiet days, set the secret to a larger list or `*` and select `own` again. Verify connections, latency, alarms and transfer. To narrow the rollout, restore the previous secret and select `own` again. Select `iot` to move everyone back.

A manual IoT hold survives recovery and needs no account secret. Use it before changing ticket settings, removing the machine or rebuilding it. An automatic fallback does not count as a hold. Removing the ticket requirement while on own also makes discovery and both checks select IoT, disables returns at the writer and causes the monitor to record a hold. Verify the hold before enabling tickets again. The switch survives removal of the machine.

#### Operation

The existing bootstrap and deploy role need no extra grants. The deploy job shares the stage’s Relay switch lock. It uses the bootstrap lookup role to check the live stack and, before installation, removal or a rebuild, to read the switch with strong consistency. These changes require an absent switch or a manual IoT hold. If the switch is on own or in automatic fallback, select `iot` in Relay switch and rerun the deploy. Production uses `ChordAccount` and roles prefixed `chord-account-relay-`. Dev adds `-dev` to the stack and role names. Each role trusts only its stage’s environment. Release reads stack outputs, exports the certificate, reads the check endpoint and verifies the relay mail path, manages temporary SSH and provisions `check`, `command` and `ticket` under `/chord-account/<stage>/relay/`. Only dev also provisions `stats` for the [load run](#dev-relay-load). Switch can only invoke the monitor. The drill uses those two roles in turn. The drain can read the switch, query recent IoT grants and disconnect clients. Never delete the switch.

**Releases and recovery.** [CloudFormation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lightsail-instance.html) owns the machine, its public ports, [static IP attachment](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lightsail-staticip.html), DNS and [exportable certificate](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-certificate.html). It cannot express a temporary runner firewall rule, install renewals or create SecureString values. Release relay runs after each enabled deployment, weekly at 04:17 UTC on Tuesday for dev and Thursday for production, and on demand, always from `main`. Only enabled stages queue an install alongside deployments. On the weekly run CI reboots when Ubuntu requests it and waits for a new boot over verified SSH before testing the installation. This can cause an automatic move to IoT Core. Check the weekly schedule after 60 days without repository activity, when GitHub can disable it. CI reads the check URL through `GetFunctionUrlConfig`, masks the URL and host in workflow logs, exports the certificate and creates the independent random secrets on first use with Parameter Store’s default key. No SSH key or secret value is supplied by an operator.

CI opens SSH only to the runner’s IPv4. It pins the [host keys Lightsail has recorded](https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_InstanceAccessDetails.html), if there are any. Before it sends anything else it asks the server for its instance id and compares it with the one Lightsail reports. An impostor cannot know the id or pass the question on, and the host key seen then holds for the rest of the release. Both the installer and the final workflow step restore and verify the two public ports. A separate function checks every minute and closes SSH when the ten minute lease expires. A failed check restores the last verified package, certificate and configuration where present. The verified pointer moves only after health, commands and both carriers pass. A first installation has no previous package. Fix the failure and rerun Release relay.

Select rotate in Release relay to install both command secrets while senders refresh and let checks accept both secrets before switching the host. Each side has 65 seconds for normal refresh. [Cached values during an outage](design.md#the-check-for-chords-own-relay) can last longer. Rerun a failed release to finish an interrupted rotation. A replacement uses the stage’s deploy workflow with rebuild selected. First select `iot` in Relay switch, then rebuild. A new generation replaces the machine and moves the same address. A manual choice of IoT Core holds until a person selects `own`. Relay switch checks both carriers before selecting `own`, and the monitor requires health and a verified [mail path](#alarm-mail). Select `iot` to repair a malformed switch.

The relay budget counts AWS IoT, Amazon Lightsail including excess transfer, and charges tagged `chord-cost=relay-check` for the check and monitoring functions and their log groups. The tag must be active in Billing for tagged costs to count. The relay topic receives alarms for Lambda errors and for [function URL 5xx responses](https://docs.aws.amazon.com/lambda/latest/dg/urls-monitoring.html), including a check that returns 503.

Release relay records the machine and the times the installation starts and ends in the stage’s `restart` parameter. This includes any reboot. A failed write leaves the release running. A missing start leaves warnings on. Without an end time the interval expires after nine minutes. While the destination is IoT Core the monitor ignores downtime during the interval, even when it reads those minutes again in the last five minutes of instance status. It warns when the machine is still down after the release. A failed lookup leaves warnings on. A move to IoT Core always sends mail.

The monitor samples the instance status and how full the relay is each minute, and the processor load and [network bytes](https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetInstanceMetricData.html) every five minutes. Monthly transfer includes both directions and carries the last sampled total across replacement after the first sample. The monitor sends one warning per condition until it clears. When the same condition returns within an hour of the warning, the monitor waits until the hour is up and warns again only if the condition is still present. An uncertain mail attempt waits 15 minutes before retry. Lambda invocation and error alarms cover missing runs and failures. The daily IoT estimate counts publishes and deliveries at the [first tier rate](costs.md) before message size rounding. It excludes connection time.

## The GitHub App

Sign-in uses a GitHub App with no permissions. Its callback URL is `https://<domain>/auth/github/callback`, it requests no user permissions, it has no webhook, "Request user authorization (OAuth) during installation" is off, and "Expire user authorization tokens" is on, so a GitHub token the issuer fails to revoke expires after eight hours. The App must be public, so that any GitHub account can install and authorize it. GitHub's documentation says a private App can be installed only on the account that owns it and that only members of the organisation that owns it can authorize it, so a private App would lock every other user out; see [Making a GitHub App public or private](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private). Its client id goes in `GH_APP_CLIENT_ID`, and a client secret generated for it goes in `GH_APP_CLIENT_SECRET`.

## The first deploy

1. Create the hosted zone, the OIDC provider, the deploy role with `AdministratorAccess` attached, and the GitHub App.
2. Create the `prod` environment and set the variables and the secret above.
3. Start the Deploy workflow by hand with the bootstrap option ticked. It bootstraps both regions and then deploys.
4. Detach `AdministratorAccess` from the deploy role.
5. Confirm that `https://<domain>/.well-known/openid-configuration` answers.
6. Once billing lists the tag key `chord-cost`, up to a day after this deploy, activate it as [The budget](#the-budget) says.

A deployment that is to serve needs an issuer that serves its discovery document and signing keys and that refuses a request without the origin secret. API Gateway reads both at the domain when it creates the sync API's authorizer, so the main stack waits until they answer there before creating it; the design's deployment section describes the wait. The authorizer also fetches the signing keys when it authorizes a request and caches them for up to two hours.

When the main stack's first creation fails, CloudFormation rolls it back and deletes what it made, but for what outlives the stack, below. Those resources have names CloudFormation generated, so they do not stop the next creation. While nobody has signed in they hold nothing that needs keeping, and can be deleted.

Every later push to `main` that passes CI deploys.

## Changing the domain

Set `ACCOUNT_DOMAIN`, and `ACCOUNT_HOSTED_ZONE` if the zone changes, change the GitHub App's callback URL, and run the workflow. The issuer's URL changes with the domain. The edge stack makes a new certificate before the main stack moves the distribution to it, so removing the old certificate may fail while the distribution still uses it. The main stack reads the certificate's ARN and the web ACL's through weak references, when it is itself updated. Afterwards, delete any certificate for the old domain left in `us-east-1`.

## The origin secret

Its value is in no template, but anyone who can read a function's configuration (`lambda:GetFunctionConfiguration`) or the distribution's (`cloudfront:GetDistributionConfig`) sees it. To rotate it, replace the secret in the CDK app, for instance by giving it a new construct id, and deploy, which updates the functions and the distribution together. Requests may be refused while that deploy runs. Writing a new value into the existing secret is not a rotation: CloudFormation reads the value only when it creates or updates a resource that holds it, so the two sides could come to differ.

## What outlives the stack

The tables, the bucket for transcripts and assets, the KMS keys, the GitHub hash key and the client secret are retained when the main stack is deleted, as is a stage's bucket for OpenTofu state. The account table also has point-in-time recovery: it can be restored, as a new table, to any moment in the last 35 days, and deleted items stay in that history for as long. A re-created stack makes new, empty ones, without any existing account, unless the retained resources are imported into it, as `cdk import` does.

The account table and the bucket for transcripts and assets are the second of each. The first pair holds the accounts made before wire 0.2.0, in a shape the API no longer reads. The stack no longer manages them, and they are retained, with the table's deletion protection still on, until they are deleted by hand.

The client secret has a fixed name, so creating the stack again fails while a secret of that name exists. It is kept from the moment the stack that made it stands: when the stack's first creation fails and rolls back, the secret is deleted with it, so a second attempt does not meet the name. If it is scheduled for deletion, restore it first:

```sh
aws secretsmanager restore-secret --region eu-north-1 --secret-id chord-account/github-app-client-secret
```

Then either import it into the stack with CloudFormation's resource import, identified by its ARN, or delete it and run the workflow, which writes the value from the `prod` environment into the new secret:

```sh
aws secretsmanager delete-secret --region eu-north-1 --secret-id chord-account/github-app-client-secret --force-delete-without-recovery
```

## The dev stage

The dev stage is a second, separate deployment of the whole service, for trying changes before they reach production. It has its own AWS account, tables, keys, bucket, functions, distribution and certificate, so an account made on it exists only there. The Deploy dev workflow deploys it only from `main`, only when started by hand. After the stacks it applies the OpenTofu module in `infra/google` in a job of its own: it signs in to AWS as the deploy role, to Google with the provider and service account above, and runs `tofu init`, `plan` and `apply` against the state in the stage's bucket. The stage's function for the push proof does not wait for it. The Push proof workflow, which is started by hand, runs the proof as its own role, which only the `dev` environment can assume and which may only invoke that function; [the push proof](push-proof.md#running-it) says what each of its modes shows.

The CDK app takes the stage from the `stage` context value, which is `prod` when not given. Production's names do not depend on it. Any other stage adds its name to the stack names (`ChordAccount-dev`, `ChordAccountEdge-dev`), to the client secret's name (`chord-account/github-app-client-secret-dev`) and to the web ACL's metric names, so two stages can stand in one account. The bucket for the OpenTofu state is named `chord-account-<stage>-tofu-state`. Everything else in the stacks has a name CloudFormation generates from the stack's.

It has, of its own:

- the AWS account, in the same organisation as production's, with its quotas and limits;
- the GitHub OIDC provider, the deploy role, which only the `dev` environment can assume, and the CDK bootstrap;
- a public hosted zone, whose name is the stage's domain, delegated from the parent domain's zone;
- the Google side of the Deploy dev workflow's last job, which [the push proof](push-proof.md#what-google-trusts) describes: a workload identity pool and provider that trust the `dev` environment, and a service account it acts as, made once by hand in the Firebase project;
- the activation of the cost tag `chord-cost`, as [The budget](#the-budget) says;
- the `dev` environment of the repository, with the variables and the secrets below.

It shares only the GitHub App, which has a callback URL for each domain, since the issuer sends its own in every request to GitHub. The stage has its own client secret of the App, so that either can be revoked alone.

The `dev` environment allows deployments only from `main`. Its variables override repository variables of the same name. Set the environment secrets as for production.

| Variable | Value |
| --- | --- |
| `AWS_ACCOUNT_ID` | The dev account's id. |
| `AWS_DEPLOY_ROLE_ARN` | The dev account's deploy role, which the workflow assumes and passes to the CDK app as `deployRole`. |
| `ACCOUNT_DOMAIN` | The stage's domain, such as `chord-dev.example.com`. It is also the hosted zone's name. |
| `OWN_RELAY` | Enables [Chord’s own relay](#chords-own-relay) on dev. |
| `ALARM_EMAIL` | Required environment secret for [alarm mail](#alarm-mail). |
| `ROTATION_DEVICE_PROOF` | Follow the [rollout order](#rotation-device-proofs) for dev independently of production. |
| `MIN_RELAY_CHORD_VERSION`, `RELAY_TICKETS`, `REQUIRE_RELAY_TICKETS`, `RELAY_ACCOUNTS`, `NOTIFICATION_ACCOUNTS`, `MESSAGE_ACCOUNTS` | As for production, store account lists in environment secrets. Only `*` goes in a variable. The relay is always on for the probe's own account on this stage. |
| `GOOGLE_WORKLOAD_IDENTITY_PROVIDER` | The workload identity provider the Deploy dev workflow signs in to Google through, as `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`. |
| `GOOGLE_SERVICE_ACCOUNT` | The email of the service account that job acts as. |
| `PUSH_PROOF` | Optional. `true` adds the [push proof](push-proof.md), a function that shows its role can send to phones through Firebase Cloud Messaging. The CDK app receives it as the context value `pushProof`, and refuses it for production. With it, the stage also has the role the Push proof workflow assumes. |
| `PUSH_PROOF_REGISTRATION_TOKEN` | A secret of the environment, optional. The FCM registration token of an installation of `com.elvalabs.chord.dev`, which the Push proof workflow reads when asked to use it or to deliver. |

`GH_APP_CLIENT_ID` comes from the repository's variables, as the App is the same. Dev reserves no concurrency by default. See [Reserved concurrency](#reserved-concurrency) before enabling the check reservation.

### Setting it up

1. Create the AWS account in the organisation.
2. In it, create the GitHub OIDC provider and the deploy role, as [above](#the-deploy-role), with the trust policy naming the `dev` environment and the same permissions policy.
3. Bootstrap `eu-north-1` and `us-east-1` with the CDK's `bootstrap` command, using an administrator of the account.
4. Create the public hosted zone for the stage's domain, and delegate it: add NS records for the domain to the parent domain's zone, in the repository that manages that zone, with the four name servers the new zone lists.
5. Add the callback URL `https://<domain>/auth/github/callback` to the GitHub App, and generate a second client secret for it.
6. Create the `dev` environment and set its variables and `GH_APP_CLIENT_SECRET`.

Its idle cost is about that of production's [fixed costs](costs.md#fixed-costs). Deleting its stacks leaves what [outlives a stack](#what-outlives-the-stack), under the dev stage's own names.

A debug build of Chord signs in to it with `CHORD_ACCOUNT_ISSUER=https://<domain>/`.

## The relay

The relay is IoT Core at `relay.<domain>`, which the main stack sets up as the design's deployment section lists. The CDK app takes these context values for it:

| Context value | Value |
| --- | --- |
| `relayAccounts` | From `RELAY_ACCOUNTS`. `*`, or account ids separated by commas; synthesis fails on anything else. Not given, the relay is off for every account. |
| `ownRelay` | From `OWN_RELAY`. Defaults to false. |
| `relayBudget` | The monthly [relay budget](#chords-own-relay) in whole US dollars. `cdk.json` sets it to `20`. |
| `rotationDeviceProof` | From `ROTATION_DEVICE_PROOF`. Defaults to false. Only the API gets `CHORD_ROTATION_DEVICE_PROOF=true` when enabled. |
| `relayTickets`, `requireRelayTickets` | From `RELAY_TICKETS` and `REQUIRE_RELAY_TICKETS`. Both default to false. |
| `minRelayChordVersion`, `firstTicketChordVersion` | From `MIN_RELAY_CHORD_VERSION` and `FIRST_TICKET_CHORD_VERSION`. Required tickets need a nonzero minimum, matching the first ticket release in production. |
| `alarmEmail` | The stage’s `ALARM_EMAIL` secret. |
| `githubSubject` | The OIDC subject prefix of this repository, as [the deploy role](#the-deploy-role) describes it, which the block and probe roles trust with `:environment:<environment>` added. `cdk.json` sets it. |
| `relayProbe` | `true` adds the signing probe’s role. Deploy dev passes it; synthesis refuses it for production. |

IoT's logging setting is one for the AWS account and region, and the stacks do not create it. It must stay off, since its logs carry client addresses: `aws iot get-v2-logging-options --region eu-north-1` answers that none is set, or `defaultLogLevel` `DISABLED`.

### Blocking an account

The Relay block workflow, started by hand with the stage, an account id and `block` or `clear`, sets or removes `relay_blocked` in the account's `META`. A block also ends the connection of each of the account's registered devices, so the account is cut off at once, and the authorizer refuses it from then on. It runs in the stage's environment as the stack's `chord-account-relay-block` role, `chord-account-relay-block-dev` on the dev stage, and refuses an account that does not exist. Nothing else writes the attribute, and it is never set by hand in the console.

### The relay probe

In production Relay probe reads only the main stack outputs, checks health and verifies MQTT refusals on both brokers over TLS and WebSockets. The production probe role has no signing, block or table permissions. Check successful discovery and admission with the enrolled clients.

On dev the Relay probe workflow, which Deploy dev runs once the stacks are deployed and which can also be started by hand, checks the dev stage's relay from outside. As the probe's role it makes two accounts of its own, signs tokens for their devices with the stage's signing key, connects to the selected relay and checks that the authorizer accepts a registered device of an account the relay is on for and refuses a missing, broken, expired or foreign token, another device's token, a missing or unreadable Chord version, an unregistered, removed or signed-out device, an account that does not exist, one the relay is off for, a blocked one and one whose `relay_blocked` is malformed, that a device is held to its own topics, and that the block script ends a connection. With tickets enabled the probe admits devices before marking one removed, deleting another registration and advancing the sign-out time. It checks that the original tickets are refused. It obtains the MQTT passwords from `GET /v1/relay`, checks that the responses forbid caching and checks a valid access token against the stage’s ticket requirement. The workflow gives the probe the environment's `RELAY_ACCOUNTS`. When it is `*` the relay is on for every account and none is off, so the probe skips the check of an account the relay is off for, prints a line saying so, and runs every other check; with accounts listed, or none, it runs that check too. It removes what it wrote when it ends. Only the dev probe can sign test credentials.

### Dev relay load

Use **Dev relay load** by hand on `main` after Deploy dev has installed that commit, alarm mail is confirmed and the owner has selected `own`. The workflow reads the switch with strong consistency and cannot change it. Select `own` with `OWN_RELAY_ACCOUNTS=*` before running. The deployed settings must include `RELAY_ACCOUNTS=*` and `RELAY_TICKETS=true`. A refusal with `enrolment` means eligibility or the switch selection is restricted. A refusal with `tickets` means the ticket setting or discovery result does not match the run. Only use `allow_without_tickets` for diagnostics on a stage without issuance. The summary marks these runs as ineligible for production.

Keep the stage quiet and avoid the weekly release. A run fails with more than ten other devices connected. A deploy, a real user, a probe that signs in or a switch drill can invalidate the result. Check the [estimated cost](costs.md#dev-load-run) and remaining monthly transfer before dispatch. For a matched comparison set both dev variables `RELAY_IOT_ECHO_P95_MS` and `RELAY_IOT_SETUP_P95_MS` to positive whole milliseconds for the same workload and location. Leave both unset for a provisional run.

* Choose `run` and enter a [load step](own-relay.md#measuring-on-dev) and 15 through 1440 minutes at full load. For up to four hours the job waits for cleanup and writes the summary. For longer runs it returns once the worker reaches full load. The summary says “No result yet” until a report is available.
* Choose `report` after a long run or to recover a missing summary. The worker removes accounts and waits until at least six minutes after full load ends to collect metrics. It retries incomplete figures for up to ten more minutes. An early report says “No result yet” and leaves the worker running. The summary gives dispatched and installed commits, ticket mode, limits and measurements. MQTT reasons are decimal, with 256 for a transport failure without a broker code. Writing the summary releases the slot for the next run. A worker failure without measurements is inconclusive. The fixed build phases `INSTALL`, `PRE_BUILD`, `BUILD` and `POST_BUILD` cover checkout, Rust compilation, Python dependencies and the worker respectively.
* Choose `stop` to remove the active run's control row. Cancelling the starting job also requests a stop for its own run. The worker checks the row during setup and about every 20 seconds under load. It stops the client and conditionally deletes its marked rows even on failure. Allow time for cleanup before another run. A killed worker can leave [marked rows](design.md#dev-load-measurements) that the next worker can reuse. A completed report remains available until collected or expired.

`chord-account-relay-load-dev` can describe the dev stack, read the switch, manage only the load control partition and start and inspect the dev load project. The project has its own role for reading the switch and load settings, updating the control partition, conditional writes in the synthetic account namespace, signing RS256 like the probe, reading the statistics parameter and reading CloudWatch and Lightsail metrics. Signing permission is sensitive because KMS cannot restrict the claims. Keep the dev environment restricted to trusted workflows on main.

Before starting a worker, the workflow checks that the dev stack’s `RelayLoadCommit` output matches the dispatched commit. A scheduled relay release alone leaves the stack unchanged. Run Deploy dev to update it.

One [CodeBuild project](https://docs.aws.amazon.com/codebuild/latest/userguide/change-project.html) in dev runs the client continuously. It checks out the dispatched commit from the history of `main` and checks the installed relay commit before creating accounts and at each sample. A mismatch fails with `source`. The deadline is fixed at dispatch for the requested duration plus one hour. The project timeout is 27 hours. Each discovery uses a fresh access token. The worker retries a transport failure, malformed JSON or server error once with the same token. Credentials travel through a private pipe. Build logs and artifacts are disabled.

### The authorizer

It is given `CHORD_ACCOUNT_TABLE`, the relay's settings as the sync API is given them, `CHORD_ISSUER`, the issuer's URL, whose key set it reads, and `CHORD_RELAY_IOT_ARN`, the `arn:aws:iot:<region>:<account>` prefix its policies are written for. Its role allows `dynamodb:GetItem` on the account table, for keys under `ACCOUNT#` and the attributes the design names, and its own log group. With tickets enabled it can also read the stage’s ticket parameter. With the relay switch enabled it can read the switch item and write [short-lived IoT grants](design.md#the-authorizer). It has 256 MB, five seconds and, when `RESERVE_CONCURRENCY` is on, a reserved concurrency of 10. It logs the reason for each refusal at info. A failed grant write also logs the service error code at error.

## Messages

The [mailbox for messages](design.md#messages) is deployed on every stage and is off until `MESSAGE_ACCOUNTS` lists an account. Keep a list of account ids in the environment secret of that name, so GitHub masks them in the public log. A change of it takes effect at the stage's next deploy. `GET /v1/account` then gives the listed account `messages` with the state `on`, and every other account `off`.

### The messages probe

`GET /v1/messages` takes a token and shares its path with `POST /v1/messages`, which takes none. The probe checks from outside that API Gateway keeps the two apart. Run it against the dev stage after a deploy that touches the routes, and before the first account is listed:

```
python3 ops/messages-probe.py https://<the stage's domain>
```

It needs Python 3 and nothing else, no credentials included. It sends listings without a token and with one that is not a token, which API Gateway has to refuse itself, and an empty deposit, which has to reach the function and be refused there. It writes nothing. Each check prints a line that begins `ok` or `FAIL`, and it exits with 1 when one fails. Do not list an account in `MESSAGE_ACCOUNTS` while a check fails.

## Idle cost

[Hosting costs](costs.md#fixed-costs) lists what the service costs with no users.

## What the functions are given

The functions take their settings from environment variables. The issuer and the sync API each run behind an HTTP API on the `$default` stage. CloudFront adds the header `x-chord-origin-secret` to every request it sends to either API, and the function behind it has to refuse an HTTP request whose header differs from `CHORD_ORIGIN_SECRET`.

### The issuer

| Variable | Holds |
| --- | --- |
| `CHORD_ISSUER` | The issuer's URL, `https://<domain>/` with the trailing slash. It is the `iss` claim as the authorizer compares it, and every address the issuer gives out is built on it. |
| `CHORD_ORIGIN_SECRET` | The expected value of `x-chord-origin-secret`. |
| `CHORD_ACCOUNT_TABLE` | The account table's name. |
| `CHORD_OPENIDDICT_TABLE` | The OpenIddict table's name. |
| `CHORD_KEY_RING_TABLE` | The name of the Data Protection key ring's table, keyed by the string `id`. |
| `CHORD_KEY_RING_KEY_ARN` | The KMS key that wraps the key ring. |
| `CHORD_SIGNING_KEY_ARN` | The RSA 2048 KMS key that signs tokens. |
| `CHORD_GITHUB_CLIENT_ID` | The GitHub App's client id. |
| `CHORD_GITHUB_CLIENT_SECRET_ARN` | The secret holding the GitHub App's client secret. It has no value until the workflow writes one. |
| `CHORD_GITHUB_HASH_KEY_ARN` | The secret holding the GitHub hash key: 32 letters and digits, whose ASCII bytes are the HMAC key. |

Its role allows:

| Actions | On |
| --- | --- |
| `dynamodb:GetItem`, `PutItem`, `UpdateItem` | The account table: every item in the partitions whose `pk` begins `ACCOUNT#`, `GITHUB#` or `POLL#`, or is `DEVICECODE`, whatever its sort key. |
| `dynamodb:DeleteItem` | The account table: the `DEVICECODE` partition alone. |
| `dynamodb:GetItem`, `DeleteItem` | The account table: the items whose `pk` begins `TICKET#`, the device tickets the API draws. |
| `dynamodb:BatchGetItem`, `BatchWriteItem`, `DeleteItem`, `GetItem`, `PutItem`, `Query`, `UpdateItem` | The OpenIddict table. |
| `dynamodb:Query` | The OpenIddict table's two indexes. |
| `dynamodb:PutItem`, `Scan` | The key ring's table. |
| `kms:GetPublicKey`, and `kms:Sign` with `RSASSA_PKCS1_V1_5_SHA_256` | The signing key. |
| `kms:Decrypt`, `Encrypt` | The key ring's key. |
| `secretsmanager:GetSecretValue` | The hash key and the client secret. |
| `logs:CreateLogStream`, `PutLogEvents` | Its log group. |

It has 1,024 MB, a 29 second timeout and, when `RESERVE_CONCURRENCY` is on, a reserved concurrency of 20. A metric filter on its log counts the lines `chord_unknown_user_code`, one for each machine sign-in code entered that the issuer does not know, and an alarm notifies the `IssuerAlarms` topic, which sends through [alarm mail](#alarm-mail), when there are more than 1,000 in an hour.

### The device code prune

The issuer's binary, run as a function of its own with `CHORD_ISSUER_TASK` set to `prune-device-codes`, serves no request. Every five minutes EventBridge invokes it, and it deletes the OpenIddict entries of approved device codes whose ten minutes have passed and that no machine redeemed, with the `DEVICECODE` items that record them. It is given `CHORD_ISSUER_TASK`, `CHORD_ISSUER`, `CHORD_ACCOUNT_TABLE` and `CHORD_OPENIDDICT_TABLE`. Its role allows `dynamodb:Query` and `DeleteItem` on the account table under the `DEVICECODE` partition alone, `dynamodb:DeleteItem`, `GetItem`, `Query` and `UpdateItem` on the OpenIddict table, and its own log group. It has 512 MB and a one minute timeout, and reserves no concurrency: the schedule is its only caller, and a run ends long before the next one starts.

### The sync API and the sweep

Both are made from the API's program and are given the same variables.

| Variable | Holds |
| --- | --- |
| `CHORD_ORIGIN_SECRET` | The expected value of `x-chord-origin-secret`. |
| `CHORD_ACCOUNT_TABLE` | The account table's name. Its `sweep` index projects the keys only. |
| `CHORD_NOTIFICATIONS_TABLE` | The notifications table's name. Unset, the service has no notifications and `GET /v1/account` does not mention them. |
| `CHORD_MESSAGES_TABLE` | The messages table's name. Unset, the service has no mailbox and `GET /v1/account` does not mention it. |
| `CHORD_BUCKET` | The bucket for transcripts, assets and the parts of messages. |
| `CHORD_MIN_VERSION` | The oldest Chord version that may sync. |
| `CHORD_LIMIT_RECORDS` | Records an account may hold: 1000000. |
| `CHORD_LIMIT_RECORD_BYTES` | A record's body, in bytes: 262144. |
| `CHORD_LIMIT_TOTAL_RECORD_BYTES` | All record bodies, in bytes: 4294967296. |
| `CHORD_LIMIT_STORAGE_BYTES` | Transcripts, in bytes: 1073741824. |
| `CHORD_LIMIT_SEGMENT_BYTES` | A segment, in bytes: 16777216. |
| `CHORD_LIMIT_ASSETS` | Assets an account may hold: 32. |
| `CHORD_LIMIT_ASSET_BYTES` | An asset, in bytes: 8388608. |
| `CHORD_LIMIT_TOTAL_ASSET_BYTES` | All assets, in bytes: 268435456. |
| `CHORD_LIMIT_DEVICES` | Registered devices: 20. At most 24. |
| `CHORD_LIMIT_WRITES_PER_HOUR` | Record writes and deletes an hour: 1200. |
| `CHORD_LIMIT_SEGMENTS_PER_HOUR` | Segments begun an hour: 240. |
| `CHORD_LIMIT_PAIRINGS_PER_HOUR` | Pairings started an hour: 5. |
| `CHORD_LIMIT_PHONE_PAIRINGS_PER_HOUR` | Phone pairings opened an hour: 10. |
| `CHORD_LIMIT_LABELS_PER_HOUR` | Device labels written an hour, by registering again included: 120. |
| `CHORD_LIMIT_ROTATIONS_PER_HOUR` | Rotations of the account key an hour: 5. |
| `CHORD_LIMIT_RESETS_PER_HOUR` | Resets an hour: 2. |
| `CHORD_LIMIT_DELETIONS_PER_HOUR` | Account deletions an hour by one GitHub user: 2. |
| `CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE` | Notification events created a minute: 10. |
| `CHORD_LIMIT_NOTIFICATIONS_PER_DAY` | Notification events created a UTC day: 500. |
| `CHORD_LIMIT_PUSH_REGISTRATIONS_PER_HOUR` | Changes of one phone's push registration an hour: 10. |
| `CHORD_LIMIT_MESSAGES_PER_MINUTE` | Messages begun a minute, and apart from those deposits sent again for messages that arrive: 30. |
| `CHORD_LIMIT_MESSAGES_PER_DAY` | The same two, a UTC day: 2000. |
| `CHORD_LIMIT_MESSAGES_WAITING` | Messages that arrive or wait for their computers at once: 500. |
| `CHORD_LIMIT_MESSAGE_BYTES_WAITING` | The envelopes and parts of those messages, in bytes: 268435456. |
| `CHORD_MESSAGES_ACCOUNTS` | The accounts the mailbox is on for, written as `CHORD_RELAY_ACCOUNTS` is. The CDK app sets it from `messageAccounts`; unset, it is `off` for every account. |
| `CHORD_NOTIFICATIONS_ACCOUNTS` | The accounts notifications are on for, written as `CHORD_RELAY_ACCOUNTS` is. The CDK app sets it from `notificationAccounts`; unset, they are `off` for every account. |
| `CHORD_NOTIFICATIONS_ENVIRONMENT` | The Firebase project phones register for, `dev` or `production`. Unset, or with another value, no Android phone can register. The CDK app sets it on a stage with a Firebase project. |
| `CHORD_NOTIFICATIONS_QUEUE` | The URL of the queue the API puts messages to phones on. Unset, it queues none and deletes the intent to wake phones alone. The CDK app sets it on a stage with a sender. |
| `CHORD_RELAY_HOST` | `relay.<domain>`, which `GET /v1/relay` names. Unset, the relay is off for every account. |
| `CHORD_RELAY_ACCOUNTS` | The accounts the relay is on for: `*` for every account, or account ids separated by commas. Unset, none. A value that is neither also means none, and the function logs an error when it starts. |
| `CHORD_RELAY_MIN_VERSION` | The oldest Chord version the relay accepts: `0.0.0` when unset. |
| `CHORD_RELAY_OWN_HOST` | The host offered to selected accounts, present only with the switch. |
| `CHORD_RELAY_FIRST_TICKET_VERSION` | Production’s first ticket release or `disabled` while unknown. |
| `CHORD_RELAY_TICKET_PARAMETER` | The name of the stage’s [ticket parameter](#relay-tickets), absent when issuance is off. |
| `CHORD_RELAY_REQUIRE_TICKETS` | Whether both relay checks require tickets. Defaults to false. |
| `CHORD_RELAY_AUTHORIZER` | The authorizer a device names when it connects. Unset when the host's default authorizer applies. |
| `CHORD_RELAY_DATA_ENDPOINT` | The AWS account's IoT data endpoint, a host name with no scheme, which the API sends `DeleteConnection` and its hints to, signed for the function's own region, so the endpoint is the one of the region the function runs in. Unset or not a host name, no connection is ended and no hint is sent. |

The sync API's role allows:

| Actions | On |
| --- | --- |
| `dynamodb:BatchGetItem`, `BatchWriteItem`, `ConditionCheckItem`, `DeleteItem`, `GetItem`, `PutItem`, `Query`, `UpdateItem` | The account table. |
| `dynamodb:Query` | The `sweep` index. |
| `dynamodb:BatchGetItem`, `Query` | The notifications table. |
| `dynamodb:PutItem`, `UpdateItem` | The notifications table, in the partitions whose `pk` begins `ACCOUNT#`, which leaves out the stop switch. |
| `dynamodb:BatchGetItem`, `DeleteItem`, `PutItem`, `Query`, `UpdateItem` | The messages table, in the partitions whose `pk` begins `ACCOUNT#`. |
| `sqs:SendMessage` | The notifications' queue, on a stage with a sender. |
| `secretsmanager:DescribeSecret` | Only the configured APNs secrets, to check for a current version. |
| `s3:GetObject`, `PutObject` | Objects under `t/`, `a/` and `m/`. |
| `iot:DeleteConnection` | Any client of the AWS account's IoT in its region. |
| `iot:Publish` | The topics `chord/v1/*/*/server`, which carry the service's own frames. |
| `logs:CreateLogStream`, `PutLogEvents` | Its log group. |

The API queries the `sweep` index only under the `HELD#<account id>#<generation>` partitions, to find the transcripts the limit removes, but the grant covers the whole index. AWS's documentation defines `dynamodb:LeadingKeys` as the table's partition key and does not say whether a query on a global secondary index is checked against the index's partition key, so the grant carries no condition that would rely on it. The role can therefore also query the `SWEEP` partition, where every account's `META` item is, and list every account id and when each account's sweep is next due. The index projects the keys only, so that is all it exposes: the `pk` and `sk` of each item in it, and its `sweep_pk` and `sweep_due`. The role has no `Scan`.

It has 512 MB, a 29 second timeout and, when `RESERVE_CONCURRENCY` is on, a reserved concurrency of 50. It reads an uploaded object's size and checksum with `HeadObject` and `ChecksumMode=ENABLED`, which needs `s3:GetObject` alone; it is not allowed `GetObjectAttributes`. It cannot list the bucket, so S3 answers its `HeadObject` for a missing object with 403 rather than 404.

The sweep's role allows:

| Actions | On |
| --- | --- |
| `dynamodb:BatchGetItem`, `BatchWriteItem`, `ConditionCheckItem`, `DeleteItem`, `GetItem`, `PutItem`, `Query`, `UpdateItem` | The account table. |
| `dynamodb:Query` | The `sweep` index. |
| `dynamodb:BatchWriteItem`, `Query` | The notifications table and the messages table, in the partitions whose `pk` begins `ACCOUNT#`: it deletes the events and messages of a deleted account. |
| `dynamodb:BatchGetItem` | The messages table, in the same partitions: it finds which parts a message names. |
| `s3:DeleteObject` | Objects under `t/`, `a/` and `m/`. |
| `s3:ListBucket` | The bucket, for the prefixes `t/`, `a/` and `m/`. |
| `logs:CreateLogStream`, `PutLogEvents` | Its log group. |

It has 512 MB, a 5 minute timeout and, when `RESERVE_CONCURRENCY` is on, a reserved concurrency of 1, which keeps its runs from overlapping. It has no HTTP API. Once an hour EventBridge invokes it with `{"source":"chord.sweep"}`, which is how the program tells a sweep from a request.

### The inbox worker

The API's program, run as a function of its own, serves no request. Once a minute EventBridge invokes it with `{"source":"chord.inbox"}`, and it does what [the design](design.md#the-inbox-worker) describes. It is given `CHORD_ACCOUNT_TABLE`, `CHORD_NOTIFICATIONS_TABLE`, `CHORD_MESSAGES_TABLE`, `CHORD_BUCKET`, `RUST_LOG` and, on a stage with a sender, `CHORD_NOTIFICATIONS_QUEUE`. Its role allows `dynamodb:BatchGetItem` and `DeleteItem` on the notifications table, in the partitions whose `pk` begins `ACCOUNT#`, `BatchGetItem`, `DeleteItem`, `PutItem` and `UpdateItem` on the messages table in the same partitions, `dynamodb:Query` on the two tables' `due` indexes, `s3:GetObject` and `DeleteObject` on the objects under `m/`, which hold the parts of messages, and on the account table, in the partitions whose `pk` begins `ACCOUNT#`, `dynamodb:Query` for the attributes `pk`, `sk` and `push` alone and `BatchGetItem` for `pk`, `sk` and `generation` alone, `sqs:SendMessage` on the queue where there is one, and its own log group. It has 256 MB and a one minute timeout, and reserves no concurrency: the schedule is its only caller, and it changes only what is still as it read it, so two runs that overlap do no harm.

Each run logs how many items it visited, deleted, left and failed on. A metric filter on its log counts the lines `chord_inbox_long_due`, from a run that found an item due for more than 15 minutes, `chord_inbox_unreadable`, from a run that could not read the index, and `chord_inbox_failed`, from a run that failed on an item, such as one whose messages it could not queue. An alarm notifies the `NotificationAlarms` topic, which sends through [alarm mail](#alarm-mail), when two of three minutes have such a line. Two more notify it when the function fails or times out in two minutes of three, and when it has not been invoked for five minutes.

## Notifications

With Firebase or APNs configured, the main stack has the queue of messages to phones, its dead-letter queue and the sender. See [Waking the phones](design.md#waking-the-phones). Dev uses Firebase project `chord-dev-30fd8`. Production uses `chord-prod-32e67` once [both Google variables](#setting-up-production-firebase) are set. Either stage can also send directly through Apple. CDK takes `notificationAccounts` from `NOTIFICATION_ACCOUNTS`. A nonempty list requires a sender and one marked entry on the deployed privacy page per configured recipient, `recipient-google` for Firebase and `recipient-apple` for APNs. CI checks the page in the deployment asset.

The queue keeps a message 15 minutes, hides one taken for three minutes, and after five receipts moves it to the dead-letter queue, which keeps it a day. Both are encrypted with SQS's own keys and refuse requests without TLS. An alarm notifies `NotificationAlarms` when the dead-letter queue holds any message.

### Setting up production Firebase

The owner runs these commands once in the existing Firebase project. Keep only this provider in the GitHub pool because another provider in the pool could issue the same subject. Keep the `prod` environment restricted to `main`. Its jobs can change IAM policies in the project.

```sh
project=chord-prod-32e67
deployer="tofu-deployer@$project.iam.gserviceaccount.com"
gcloud services enable --project="$project" iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com
number=$(gcloud projects describe "$project" --format='value(projectNumber)')
pool="projects/$number/locations/global/workloadIdentityPools/github"

gcloud iam workload-identity-pools create github --project="$project" --location=global --display-name="GitHub Actions"
gcloud iam workload-identity-pools providers create-oidc chord-account \
  --project="$project" --location=global --workload-identity-pool=github \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.environment=assertion.environment" \
  --attribute-condition="assertion.repository_id=='1476021588' && assertion.repository_owner_id=='104144722' && assertion.environment=='prod' && assertion.ref=='refs/heads/main'"

gcloud iam service-accounts create tofu-deployer --project="$project" --display-name="Applies infra/google from the Deploy workflow"
for role in roles/serviceusage.serviceUsageAdmin roles/iam.roleAdmin roles/iam.serviceAccountAdmin roles/iam.workloadIdentityPoolAdmin roles/resourcemanager.projectIamAdmin; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$deployer" --role="$role" --condition=None
done
gcloud iam service-accounts add-iam-policy-binding "$deployer" --project="$project" \
  --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/$pool/subject/repo:elva-labs@104144722/chord-account@1476021588:environment:prod"

echo "GOOGLE_WORKLOAD_IDENTITY_PROVIDER=$pool/providers/chord-account"
echo "GOOGLE_SERVICE_ACCOUNT=$deployer"
```

Set the two variables printed above on the repository's `prod` environment. Leave `NOTIFICATION_ACCOUNTS` unset. The Deploy job passes them to CDK as `googleProvider` and `googleServiceAccount` and tells the Google job whether both are present. With either missing, production has no Firebase configuration and the Google job is skipped. The stack keeps the state bucket even then so the state survives removal of the variables.

CDK reads the project number from the GitHub provider to form the sender's audience for the separate AWS provider. After the stacks deploy, the Google job applies `infra/google` at the same commit, using `backend-prod.hcl` and `tfvars-prod.tfvars`. Check that it succeeded before setting any notification accounts. The [push proof](push-proof.md) runs only on dev.

### Setting up APNs

Before rolling back a stage that sends only through Apple, clear the `NOTIFICATION_ACCOUNTS` variable for that stage. For production, also clear the `prod` environment secret of the same name. Without a Firebase project the older stack has no sender and refuses a nonempty list.

Leave the APNs variables unset until the key is stored. CDK creates no Apple secret. Repeat these steps separately for each environment.

1. An **Admin** is the least privileged role Apple allows to [create a private key](https://developer.apple.com/help/account/keys/create-a-private-key/). In Certificates, Identifiers & Profiles, open Keys and add a key. Enable only Apple Push Notification service. Choose Configure, **Topic Specific**, just the app’s bundle id and one environment. Use Sandbox for development builds and Production for TestFlight and the App Store. Check the signed app’s `aps-environment` entitlement. Keep the key id and the team id from Membership details. Apple lets you download the `.p8` only once. Save it on encrypted storage outside the checkout and any synced folder.
2. On a private terminal with Python 3 and Boto3, select the stage owner’s AWS profile and verify the account. Save the following as a local script and run it without shell tracing or SDK debug logging. It reads the file directly, prompts without echo for the ids and [creates the secret](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/secretsmanager/client/create_secret.html) in Stockholm. Only the ARN is printed. Keep the file and values out of chat, GitHub, command arguments and shell history.

```python
import getpass, json, pathlib, boto3

stage = input("Stage (dev or prod) ")
env = input("APNs (sandbox or production) ")
if stage not in ("dev", "prod") or env not in ("sandbox", "production"):
    raise SystemExit("Check the stage and environment")
path = pathlib.Path(getpass.getpass("Path to .p8 ")).expanduser()
value = dict(key_id=getpass.getpass("Key ID "), team_id=getpass.getpass("Team ID "),
             p8=path.read_text(encoding="ascii"))
client = boto3.client("secretsmanager", region_name="eu-north-1")
print(client.create_secret(Name=f"chord-account/{stage}/apns-{env}",
                           SecretString=json.dumps(value))["ARN"])
```

3. In the stage’s GitHub environment set the topic to the bundle id, then set the full [secret ARN](https://docs.aws.amazon.com/secretsmanager/latest/userguide/whats-in-a-secret.html), including its six-character suffix. Use `APNS_SANDBOX_TOPIC` and `APNS_SANDBOX_SECRET_ARN` or `APNS_PRODUCTION_TOPIC` and `APNS_PRODUCTION_SECRET_ARN`. The workflows pass these to CDK as `apnsSandboxTopic`, `apnsSandboxSecretArn`, `apnsProductionTopic` and `apnsProductionSecretArn`. Keep the account list unchanged. After CI deploys, check the provider and environment in `GET /v1/account`. The API checks for a current secret version at startup and retries missing or failed checks on the next invocation after a minute. Only a send tests the key. Check the sender alarm before widening the account list.

### The sender

The API's program, run as a function of its own that the queue invokes with one message at a time and at most five at once. It reports a message it will try again as a failure of the batch and hides it for the wait. It has 256 MB, a 30 second timeout, and reserves no concurrency, since the queue's limit holds it. It gets `CHORD_ACCOUNT_TABLE`, `CHORD_NOTIFICATIONS_TABLE`, `CHORD_NOTIFICATIONS_QUEUE` and `RUST_LOG`. Firebase adds `CHORD_NOTIFICATIONS_ENVIRONMENT` and [the Google settings](push-proof.md#what-the-function-is-given). Each configured APNs environment adds its two variables above with a `CHORD_` prefix. The API gets only the ARN variables. The sender logs outcomes without ids or addresses. A provider refusal logs `chord_push_refused`. Missing AWS credentials or an unusable Apple key logs `chord_push_credentials`.

It runs as `chord-account-push-sender` in production and `chord-account-push-sender-<stage>` elsewhere, the name Google trusts, which the push proof's function shares where it is on. The role allows:

| Actions | On |
| --- | --- |
| `dynamodb:BatchGetItem` | The account table, in the partitions whose `pk` begins `ACCOUNT#`, for `pk`, `sk`, `generation`, `push` and `ttl` alone. |
| `dynamodb:UpdateItem` | The account table, in the same partitions, for `pk`, `sk` and `push` alone: it removes a registration. |
| `dynamodb:BatchGetItem` | The notifications table, in the partitions `SENDER` and those whose `pk` begins `ACCOUNT#`, for every attribute but the envelope. |
| `secretsmanager:GetSecretValue` | The configured APNs secrets, restricted by [`lambda:SourceFunctionArn`](https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html) to the sender function. The push proof cannot read them. |
| `sqs:ReceiveMessage`, `DeleteMessage`, `ChangeMessageVisibility`, `GetQueueAttributes`, `GetQueueUrl` | The queue. |
| `logs:CreateLogStream`, `PutLogEvents` | Its log group, and the push proof's where it is on. |

An alarm notifies `NotificationAlarms` when it fails or times out in two minutes of three. A permanent provider refusal can leave the dead-letter queue empty. The sender alarm notifies `NotificationAlarms` on any `chord_push_refused` or `chord_push_credentials` line in five minutes. On stages with APNs it also counts `chord_push_apns_server_error` for every 5xx. Check Apple’s service status for those errors. [Apple requires a 15-minute wait](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns) before sending that payload again, which leaves no time for another attempt.

For APNs `BadDeviceToken` and `DeviceTokenNotForTopic`, check the bundle id and the signed app’s environment against the stage settings. The sender logs `chord_push_refused` when the phone refreshed its registration less than five minutes ago or when the same instance saw either error for a different address in that environment less than 15 minutes ago. Each instance keeps only the last address fingerprint and time in memory per environment. Errors split across instances can go uncounted. Other occurrences log `invalid_argument` without raising the alarm. Neither answer removes the registration or retries the message.

### The stop switch

The Notifications stop workflow, started by hand with the stage and `stop` or `clear`, puts or deletes the stop switch, the item `SENDER` `STOP` of the notifications table, and takes effect without a deploy. It runs in the stage's environment as the role `chord-account-push-stop`, `chord-account-push-stop-dev` on the dev stage, which may read the main stack's outputs to find the table and may put and delete items in the partition `SENDER` with the attributes `pk`, `sk` and `stopped`, and nothing else. IAM narrows a DynamoDB grant to a partition key and not to a sort key, so the role could write any sort key under `SENDER`; the stop switch is the only item there that the service reads, and an item without `due_pk` is in no index. The stack output `NotificationsTable` names the table. The role exists on every stage, with a sender or without.

### The budget

The edge stack has a budget of 50 dollars a month on the cost tag `chord-cost` with the value `notifications`, which the notifications table, the queues, the sender, the inbox worker and their log groups carry. It notifies the topic for the budget, which sends through [alarm mail](#alarm-mail), when the month's actual cost passes 80% of it and when its forecast passes all of it. A tag counts only once it is activated as a cost allocation tag, and until then the budget counts nothing. Activating it is a step made by hand, once for each AWS account, production's and the dev stage's: after the first deploy that tags a resource, and once billing lists the key `chord-cost`, which takes up to a day, activate it in the AWS console under Billing and Cost Management, Cost allocation tags. When the AWS account is a member of an organization, only the organization's management account can activate tags, so it is activated there. No workflow does this, and the deploy role has no permission for it.
