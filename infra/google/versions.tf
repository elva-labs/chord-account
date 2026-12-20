terraform {
  required_version = ">= 1.13.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }

  # The bucket and key come from backend-<stage>.hcl. The state is kept in
  # the stage's AWS account, since a Firebase project without a billing
  # account can hold no bucket.
  backend "s3" {}
}

provider "google" {
  project = var.project
}
