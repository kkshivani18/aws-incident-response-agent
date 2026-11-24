variable "aws_region" {
  description = "AWS region for provisioning resources"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment name"
  type        = string
  default     = "dev"
}

variable "bucket_name" {
  description = "Explicit S3 bucket name"
  type        = string
  default     = "aira-sre-runbooks-523234425765-us-east-1"
}
