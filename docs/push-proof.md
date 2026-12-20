# Proving that a Lambda role can send through FCM

The push proof is a function on the dev stage that sends one Firebase Cloud Messaging (FCM) message as a Google service account, without a Google key stored anywhere. It shows that Google accepts the function's AWS role. The function runs as the role of the stage's notification sender, which [the design](design.md#waking-the-phones) describes, so a proof that passes shows that the sender's role is trusted too.

It works in three calls to Google:

1. The function signs an AWS `GetCallerIdentity` request with its role's credentials, which Lambda puts in its environment, and gives it to Google's Security Token Service. Google sends the request to AWS, reads the role's ARN from the answer, and returns a federated token.
2. With that token, the IAM Credentials API gives an access token of the service account. It lasts an hour and holds the scope `https://www.googleapis.com/auth/firebase.messaging` alone. The function keeps it until five minutes before it expires.
3. With the access token, the function posts the message to FCM's HTTP v1 API. The message holds `data.id`, the registration token it is for and the Android priority `HIGH`, and no notification.

The service account is needed because Google does not list FCM among the [services that take a federated token directly](https://docs.cloud.google.com/iam/docs/federated-identity-supported-services).

## Setting up Google Cloud

What Google holds is the OpenTofu module in `infra/google`: the APIs the proof calls, a custom role that may only send messages, the service account `fcm-sender` that holds it, the workload identity pool `chord-account` with its one AWS provider `aws-lambda`, and the grant that lets the AWS role act as the service account. Every predefined role that may send also manages topic subscriptions or more, which is why the role is a custom one. The names are the ones the CDK app gives the stage's sender and the proof in `Firebase.cs`, so they are not to be changed in one place alone.

The Deploy dev workflow applies it, after the CDK deploy, in a job of the `dev` environment. Nobody applies it from their own machine. The job signs in to AWS as the deploy job does, and to Google through workload identity federation with no key, as the service account `tofu-deployer`. It then runs `tofu init`, `tofu plan` and `tofu apply` in `infra/google`. CI formats and validates the module without reaching Google.

Each stage has a `backend-<stage>.hcl`, which names the bucket its state is kept in, and a `tfvars-<stage>.tfvars`. The dev stage's project is `chord-dev-30fd8`, whose number is `93345804309`. The AWS account's id is not kept in the repository; the job reads it from the variable `AWS_ACCOUNT_ID` of the `dev` environment.

The state is kept in the S3 bucket `chord-account-<stage>-tofu-state` of the stage's AWS account, since a Firebase project without a billing account can hold no bucket of its own. The stage's main stack holds the bucket, which the Deploy dev workflow makes whether or not the proof is on, since removing what Google holds needs the state. The bucket is private, versioned and retained when the stack is deleted, and its noncurrent versions expire after 90 days. The bucket's policy lets the AWS deploy role read and write the state object and its lock file, and list the bucket, and nothing else; [the deploy notes](deploy.md#the-deploy-role) say how the role is named. Without the role, the job's `tofu init` fails.

### What Google trusts

The job needs a trust that exists before the module can be applied, so it cannot come from the module. It was made once by hand in the project `chord-dev-30fd8`: the APIs it calls, a workload identity pool `github` with an OIDC provider `chord-account` that accepts GitHub's tokens only from the `dev` environment of `elva-labs/chord-account`, and the service account `tofu-deployer`, which that environment may act as. The service account holds the project roles that manage the module's APIs, custom role, service account, pool and IAM bindings.

```sh
gcloud services enable --project=chord-dev-30fd8 iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com

gcloud iam workload-identity-pools create github --project=chord-dev-30fd8 --location=global --display-name="GitHub Actions"

gcloud iam workload-identity-pools providers create-oidc chord-account --project=chord-dev-30fd8 --location=global --workload-identity-pool=github --issuer-uri="https://token.actions.githubusercontent.com" --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.environment=assertion.environment" --attribute-condition="assertion.repository=='elva-labs/chord-account' && assertion.environment=='dev'"

gcloud iam service-accounts create tofu-deployer --project=chord-dev-30fd8 --display-name="Applies infra/google from the Deploy dev workflow"

# For each of roles/serviceusage.serviceUsageAdmin, roles/iam.roleAdmin, roles/iam.serviceAccountAdmin, roles/iam.workloadIdentityPoolAdmin and roles/resourcemanager.projectIamAdmin:
gcloud projects add-iam-policy-binding chord-dev-30fd8 --member=serviceAccount:tofu-deployer@chord-dev-30fd8.iam.gserviceaccount.com --role=<role> --condition=None

gcloud iam service-accounts add-iam-policy-binding tofu-deployer@chord-dev-30fd8.iam.gserviceaccount.com --project=chord-dev-30fd8 --role=roles/iam.workloadIdentityUser --member="principalSet://iam.googleapis.com/projects/93345804309/locations/global/workloadIdentityPools/github/attribute.environment/dev"
```

The `dev` environment names them in two variables, `GOOGLE_WORKLOAD_IDENTITY_PROVIDER`, which is `projects/93345804309/locations/global/workloadIdentityPools/github/providers/chord-account`, and `GOOGLE_SERVICE_ACCOUNT`, which is `tofu-deployer@chord-dev-30fd8.iam.gserviceaccount.com`.

Whoever can start the Deploy dev workflow from a branch can change what Google holds in the project through this trust, since the token's subject is the environment and not the branch. The job applies the plan it makes without a pause, and the ids of the pool and of the provider cannot be changed afterwards: the id of a deleted pool or provider cannot be used again for 30 days.

**The pool is for this one provider alone and must never get another.** The grant names a subject of the pool, whichever provider it came through, so a second provider that gave the same subject could act as the service account too. Anything else that needs federation gets a pool of its own.

The subject is the role's name rather than the whole ARN, because the ARN ends in the function's name, which changes when the function is replaced, and because Google allows a subject 127 bytes, which the ARN can exceed.

If the Google organisation sets the policy `constraints/iam.workloadIdentityPoolAwsAccounts`, it has to allow the AWS account, or the provider cannot be created. A change to IAM can take a few minutes to apply.

Google trusts the AWS role by its name. Whoever can create a role or deploy a function in the dev stage's AWS account can therefore send messages through `chord-dev-30fd8`.

## Deploying the proof

The dev stage always has the role `chord-account-push-sender-dev`, the notification sender's, which only Lambda may assume. Set the variable `PUSH_PROOF` of the repository's `dev` environment to `true` and run the Deploy dev workflow. The main stack then also has:

- the function `chord-account-push-proof-sender-dev`, with 256 MB and a 30 second timeout;
- its log group, kept for a month, which the sender's role may also write to;
- the role `chord-account-push-proof-dev`, which GitHub's OIDC provider lets only the `dev` environment of this repository assume and which may only invoke the function, so the workflow below needs no other permission;
- the stack output `PushProofFunction`, the function's name.

The function has no route, URL, schedule or permission for another service to invoke it. With `PUSH_PROOF` unset or `false` none of these exist, and a later deploy removes them. Synthesis refuses the proof for production.

## Running it

The Push proof workflow runs it, on the `dev` environment, started by hand. It assumes the role `chord-account-push-proof-dev` through GitHub's OIDC provider, invokes the function, prints the answer, and fails unless the answer is the one expected for the mode it ran in. When it is not, the error names the outcome and the step the answer holds. The answer holds no secret, so it is printed whole.

| Mode | Registration token | Expected answer |
| --- | --- | --- |
| Default: a dry run | A made-up one | `{"dry_run":true,"outcome":"invalid_argument"}` |
| `use_secret_token`: a dry run | The environment's secret `PUSH_PROOF_REGISTRATION_TOKEN`, the FCM registration token of an installation of `com.elvalabs.chord.dev` | `{"dry_run":true,"outcome":"accepted"}` |
| `deliver`: a send | The same secret | `{"dry_run":false,"outcome":"accepted"}` |

A dry run has FCM check the message and deliver it to no device. A send delivers it to the device, with `data.id` set to `proof`.

The registration token is never an input of the workflow. It is read from the secret, written to a file that the invocation reads and masked in the log, so that it is in no log, input or run metadata of the run.

An answer of `invalid_argument` to the made-up token means the answer came from FCM itself, so Google accepted the AWS role and the service account's token was issued. It is weaker than `accepted`, which shows that FCM would have let the service account send.

Any other answer says what failed:

| Outcome | Meaning |
| --- | --- |
| `refused` at `exchange` | Google did not accept the AWS role. The pool or the provider is missing, or its account id or condition does not match. |
| `refused` at `impersonation` | The role may not act as the service account, the account does not exist, or the IAM Credentials API is off. |
| `refused` at `send` with `PERMISSION_DENIED` | The service account lacks the custom role, or the FCM API is off. |
| `refused` at `send` with `SENDER_ID_MISMATCH` | The registration token belongs to another Firebase project. |
| `unregistered` | FCM no longer knows the registration token. |
| `later` | Google is over a limit, unavailable or failed for the moment (429, 503 or 500). Wait at least until `at`, in seconds since 1970, and longer each time it happens again. |
| `unreachable`, `unreadable` | A call to Google got no answer in five seconds, or one that does not read. |
| `credentials` | The function has no usable AWS credentials. |
| `bad_event` | The event is not as above. |

`status` and `code` beside `refused` are Google's. No answer and no log line holds a token, a registration token or a message id.

## What the function is given

| Variable | Holds |
| --- | --- |
| `CHORD_PUSH_PROJECT` | The Firebase project's id. |
| `CHORD_PUSH_AUDIENCE` | The provider, as `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`. |
| `CHORD_PUSH_SERVICE_ACCOUNT` | The service account's email. |
| `CHORD_PUSH_AWS_STS_URL` | Where Google sends the signed request. Unset, AWS STS in the function's region. |
| `CHORD_PUSH_GOOGLE_STS_URL`, `CHORD_PUSH_IAM_CREDENTIALS_URL`, `CHORD_PUSH_FCM_URL` | The origins of Google's three services. Unset, the public ones. |

## Removing it

Set `PUSH_PROOF` to `false` and deploy the dev stage. On Google's side, what the module made stays until it is destroyed, which needs the state in the stage's bucket and a login as `tofu-deployer`; `tofu destroy -var-file=tfvars-dev.tfvars` in `infra/google` then ends the AWS role's access, which stops the notification sender of the stage as well. For 30 days the pool can be restored with `gcloud iam workload-identity-pools undelete`, and until they have passed its id cannot be used for a new one.
