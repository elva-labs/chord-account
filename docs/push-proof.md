# Proving that a Lambda role can send through FCM

The push proof is a function on the dev stage that sends one Firebase Cloud Messaging (FCM) message as a Google service account, without a Google key stored anywhere. It shows that Google accepts the function's AWS role. Nothing in the service uses it.

It works in three calls to Google:

1. The function signs an AWS `GetCallerIdentity` request with its role's credentials, which Lambda puts in its environment, and gives it to Google's Security Token Service. Google sends the request to AWS, reads the role's ARN from the answer, and returns a federated token.
2. With that token, the IAM Credentials API gives an access token of the service account. It lasts an hour and holds the scope `https://www.googleapis.com/auth/firebase.messaging` alone. The function keeps it until five minutes before it expires.
3. With the access token, the function posts the message to FCM's HTTP v1 API. The message holds `data.id`, the registration token it is for and the Android priority `HIGH`, and no notification.

The service account is needed because Google does not list FCM among the [services that take a federated token directly](https://docs.cloud.google.com/iam/docs/federated-identity-supported-services).

## Setting up Google Cloud

What Google holds is the OpenTofu module in `infra/google`: the APIs the proof calls, a custom role that may only send messages, the service account `fcm-sender` that holds it, the workload identity pool `chord-account` with its one AWS provider `aws-lambda`, and the grant that lets the AWS role act as the service account. Every predefined role that may send also manages topic subscriptions or more, which is why the role is a custom one. The names are the ones the function is given in `PushProof.cs`, so they are not to be changed in one place alone.

An owner of the Firebase project applies it by hand, with their own Google login. No workflow applies it: that would need a role in GitHub that may change the project's IAM, a wider trust than what the module makes. CI formats and validates the module without reaching Google.

Each stage has a `backend-<stage>.hcl`, which names the bucket its state is kept in, and a `tfvars-<stage>.tfvars`. The dev stage's project is `chord-dev-30fd8`, whose number is `93345804309`. The AWS account's id is given when applying and is not kept in the repository; it is the variable `AWS_ACCOUNT_ID` of the repository's `dev` environment.

The state is kept in an S3 bucket of the stage's AWS account, since a Firebase project without a billing account can hold no bucket of its own. Applying therefore needs a login to both: Google's for what is made, and AWS credentials for the stage's account that may read and write the bucket. The bucket is made once, before the first `init`:

```sh
aws s3api create-bucket --bucket chord-account-dev-tofu-state --region eu-north-1 \
  --create-bucket-configuration LocationConstraint=eu-north-1
aws s3api put-public-access-block --bucket chord-account-dev-tofu-state \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket chord-account-dev-tofu-state \
  --versioning-configuration Status=Enabled
```

Then, from `infra/google`, signed in with `gcloud auth login` and with the AWS credentials in the environment or in `AWS_PROFILE`:

```sh
export GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token)
export TF_VAR_aws_account_id=$(gh variable get AWS_ACCOUNT_ID --env dev --repo elva-labs/chord-account)

tofu init -backend-config=backend-dev.hcl
tofu plan -var-file=tfvars-dev.tfvars -out=dev.tfplan
tofu apply dev.tfplan
```

The token lasts an hour. Read the plan before applying it: the ids of the pool and of the provider cannot be changed afterwards, and the id of a deleted pool or provider cannot be used again for 30 days.

**The pool is for this one provider alone and must never get another.** The grant names a subject of the pool, whichever provider it came through, so a second provider that gave the same subject could act as the service account too. Anything else that needs federation gets a pool of its own.

The subject is the role's name rather than the whole ARN, because the ARN ends in the function's name, which changes when the function is replaced, and because Google allows a subject 127 bytes, which the ARN can exceed.

If the Google organisation sets the policy `constraints/iam.workloadIdentityPoolAwsAccounts`, it has to allow the AWS account, or the provider cannot be created. A change to IAM can take a few minutes to apply.

Google trusts the AWS role by its name. Whoever can create a role or deploy a function in the dev stage's AWS account can therefore send messages through `chord-dev-30fd8`.

## Deploying the proof

Set the variable `PUSH_PROOF` of the repository's `dev` environment to `true` and run the Deploy dev workflow. The main stack then also has:

- the role `chord-account-push-sender-dev`, which only Lambda may assume and which may only write to the function's log group;
- the function, with 256 MB and a 30 second timeout;
- its log group, kept for a month;
- the stack output `PushProofFunction`, the function's name.

The function has no route, URL, schedule or permission for another service to invoke it. With `PUSH_PROOF` unset or `false` none of these exist, and a later deploy removes them. Synthesis refuses the proof for production.

## Running it

This needs AWS credentials for the dev stage's account that may read the stack and invoke the function, and the FCM registration token of an installation of `com.elvalabs.chord.dev`. The token goes in a file so that it stays out of the shell's history.

```sh
function=$(aws cloudformation describe-stacks --region eu-north-1 --stack-name ChordAccount-dev \
  --query "Stacks[0].Outputs[?OutputKey=='PushProofFunction'].OutputValue" --output text)

# event.json holds {"registration_token": "<the token>"}
aws lambda invoke --region eu-north-1 --function-name "$function" \
  --cli-binary-format raw-in-base64-out --payload file://event.json answer.json
cat answer.json
rm event.json
```

The event is a dry run: FCM checks the message and delivers it to no device. Adding `"deliver": true` sends it, and `"id"` sets `data.id`, which is otherwise `proof`.

**A pass is `{"dry_run":true,"outcome":"accepted"}`.** Every step worked, for a registration token FCM knows.

Without a phone, a made-up registration token is expected to give `{"dry_run":true,"outcome":"invalid_argument"}`. The answer then came from FCM itself, so Google accepted the AWS role and the service account's token was issued. It is weaker than a pass, since it does not show that FCM would have let the service account send.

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

Set `PUSH_PROOF` to `false` and deploy the dev stage. On Google's side, `tofu destroy -var-file=tfvars-dev.tfvars` from `infra/google` ends the AWS role's access. For 30 days the pool can be restored with `gcloud iam workload-identity-pools undelete`, and until they have passed its id cannot be used for a new one.
