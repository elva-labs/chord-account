terraform {
  required_version = ">= 1.13.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }

  # The bucket and prefix come from backend-<stage>.hcl.
  backend "gcs" {}
}

provider "google" {
  project = var.project
}
