output "audience" {
  description = "What the function names the provider by, as CHORD_PUSH_AUDIENCE."
  value       = "//iam.googleapis.com/${local.pool}/providers/${google_iam_workload_identity_pool_provider.aws.workload_identity_pool_provider_id}"
}

output "service_account" {
  description = "The account the function sends as, as CHORD_PUSH_SERVICE_ACCOUNT."
  value       = google_service_account.sender.email
}
