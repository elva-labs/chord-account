variable "project" {
  description = "The id of the stage's Firebase project."
  type        = string
}

variable "aws_account_id" {
  description = "The 12-digit id of the stage's AWS account. It is given when applying and is not kept in the repository."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "An AWS account id is 12 digits."
  }
}

variable "aws_role" {
  description = "The name of the AWS role the sending function runs as, which the CDK app names."
  type        = string
}
