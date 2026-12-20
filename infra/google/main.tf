# What lets one AWS role send through Firebase Cloud Messaging as a Google
# service account, with no Google key stored anywhere. The names here are the
# ones the CDK app gives the function, in PushProof.cs.

data "google_project" "this" {
  project_id = var.project
}

locals {
  # Google names a pool's principals by the project's number, not its id.
  pool = "projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${google_iam_workload_identity_pool.account.workload_identity_pool_id}"
}

resource "google_project_service" "needed" {
  for_each = toset([
    "cloudresourcemanager.googleapis.com",
    "fcm.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
  ])

  service            = each.key
  disable_on_destroy = false
}

# Every predefined role that may send also manages topic subscriptions or
# more, so the role is a custom one.
resource "google_project_iam_custom_role" "sender" {
  role_id     = "fcmMessageSender"
  title       = "FCM message sender"
  stage       = "GA"
  permissions = ["cloudmessaging.messages.create"]

  depends_on = [google_project_service.needed]
}

resource "google_service_account" "sender" {
  account_id   = "fcm-sender"
  display_name = "Sends FCM messages"

  depends_on = [google_project_service.needed]
}

resource "google_project_iam_member" "sender" {
  project = var.project
  role    = google_project_iam_custom_role.sender.id
  member  = google_service_account.sender.member
}

# The pool is for the one provider below and gets no other: the grant at the
# end names a subject of the pool, whichever provider it came through. Neither
# id can be changed, and the id of a deleted pool or provider cannot be used
# again for 30 days.
resource "google_iam_workload_identity_pool" "account" {
  workload_identity_pool_id = "chord-account"
  display_name              = "Chord account"

  depends_on = [google_project_service.needed]
}

resource "google_iam_workload_identity_pool_provider" "aws" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.account.workload_identity_pool_id
  workload_identity_pool_provider_id = "aws-lambda"

  # The subject is the role's name: the whole ARN ends in the function's
  # name, which changes when the function is replaced, and can exceed the 127
  # bytes Google allows a subject.
  attribute_mapping = {
    "google.subject" = "assertion.arn.extract('assumed-role/{role}/')"
  }
  attribute_condition = "assertion.arn.startsWith('arn:aws:sts::${var.aws_account_id}:assumed-role/${var.aws_role}/')"

  aws {
    account_id = var.aws_account_id
  }
}

resource "google_service_account_iam_member" "federated" {
  service_account_id = google_service_account.sender.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${local.pool}/subject/${var.aws_role}"
}
