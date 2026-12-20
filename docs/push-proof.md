# Proving that a Lambda role can send through FCM

The push proof is a function on the dev stage that sends one Firebase Cloud Messaging (FCM) message as a Google service account, without a Google key stored anywhere. It shows that Google accepts the function's AWS role. Nothing in the service uses it.

It works in three calls to Google:

1. The function signs an AWS `GetCallerIdentity` request with its role's credentials, which Lambda puts in its environment, and gives it to Google's Security Token Service. Google sends the request to AWS, reads the role's ARN from the answer, and returns a federated token.
2. With that token, the IAM Credentials API gives an access token of the service account. It lasts an hour and holds the scope `https://www.googleapis.com/auth/firebase.messaging` alone. The function keeps it until five minutes before it expires.
3. With the access token, the function posts the message to FCM's HTTP v1 API. The message holds `data.id`, the registration token it is for and the Android priority `HIGH`, and no notification.

The service account is needed because Google does not list FCM among the [services that take a federated token directly](https://docs.cloud.google.com/iam/docs/federated-identity-supported-services).

## Setting up Google Cloud

This is done once, by an owner of the Firebase project `chord-dev-30fd8`, whose number is `93345804309`. The names below are the ones the function is given, so they are not to be changed here alone.

`DEV_AWS_ACCOUNT_ID` is the 12-digit id of the dev stage's AWS account: the variable `AWS_ACCOUNT_ID` of the repository's `dev` environment, which `gh variable get AWS_ACCOUNT_ID --env dev --repo elva-labs/chord-account` prints.

```sh
DEV_AWS_ACCOUNT_ID=<the dev stage's AWS account id>
PROJECT=chord-dev-30fd8
PROJECT_NUMBER=93345804309
AWS_ROLE=chord-account-push-sender-dev
SENDER=fcm-sender@$PROJECT.iam.gserviceaccount.com
```

Enable the APIs:

```sh
gcloud services enable --project="$PROJECT" \
  iam.googleapis.com cloudresourcemanager.googleapis.com \
  iamcredentials.googleapis.com sts.googleapis.com fcm.googleapis.com
```

Create a role that may only send messages, and a service account that holds it. Every predefined role that may send also manages topic subscriptions or more, so the role is a custom one:

```sh
gcloud iam roles create fcmMessageSender --project="$PROJECT" \
  --title="FCM message sender" --stage=GA \
  --permissions=cloudmessaging.messages.create

gcloud iam service-accounts create fcm-sender --project="$PROJECT" \
  --display-name="Sends FCM messages"

gcloud projects add-iam-policy-binding "$PROJECT" \
  --member="serviceAccount:$SENDER" \
  --role="projects/$PROJECT/roles/fcmMessageSender" --condition=None
```

Create the workload identity pool, and in it a provider that accepts the one role of the one AWS account. Check both ids before running this: neither can be changed later, and the id of a deleted pool or provider cannot be used again for 30 days.

```sh
gcloud iam workload-identity-pools create chord-account --project="$PROJECT" \
  --location=global --display-name="Chord account"

gcloud iam workload-identity-pools providers create-aws aws-lambda --project="$PROJECT" \
  --location=global --workload-identity-pool=chord-account \
  --account-id="$DEV_AWS_ACCOUNT_ID" \
  --attribute-mapping="google.subject=assertion.arn.extract('assumed-role/{role}/')" \
  --attribute-condition="assertion.arn.startsWith('arn:aws:sts::$DEV_AWS_ACCOUNT_ID:assumed-role/$AWS_ROLE/')"
```

The subject is the role's name rather than the whole ARN, because the ARN ends in the function's name, which changes when the function is replaced, and because Google allows a subject 127 bytes, which the ARN can exceed.

**The pool is for this one provider alone and must never get another.** The grant below names a subject of the pool, whichever provider it came through, so a second provider that gave the same subject could act as the service account too. Anything else that needs federation gets a pool of its own.

Let that role act as the service account:

```sh
gcloud iam service-accounts add-iam-policy-binding "$SENDER" --project="$PROJECT" \
  --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/chord-account/subject/$AWS_ROLE"
```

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

Set `PUSH_PROOF` to `false` and deploy the dev stage. On Google's side, `gcloud iam workload-identity-pools delete chord-account --project=chord-dev-30fd8 --location=global` ends the AWS role's access. For 30 days the pool can be restored with `gcloud iam workload-identity-pools undelete`, and until they have passed its id cannot be used for a new one.
