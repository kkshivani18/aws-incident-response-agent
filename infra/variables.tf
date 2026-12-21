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
  description = "Optional explicit S3 bucket name for runbooks. Leave empty to auto-generate per AWS account and region."
  type        = string
  default     = ""
}

variable "target_cluster_name" {
  description = "Optional ECS cluster name to scope AIRA discovery and remediation. Leave empty to support any cluster containing tagged services."
  type        = string
  default     = ""
}

variable "managed_tag_key" {
  description = "ECS resource tag key required for AIRA remediation opt-in (ABAC)."
  type        = string
  default     = "aira-managed"
}

variable "managed_tag_value" {
  description = "ECS resource tag value required for AIRA remediation opt-in (ABAC)."
  type        = string
  default     = "true"
}

variable "approved_services" {
  description = "Optional explicit list of ECS service names allowed for remediation. Leave empty to allow any service carrying managed_tag_key=managed_tag_value."
  type        = list(string)
  default     = []
}

variable "max_scale_count" {
  description = "Hard upper bound on ECS desiredCount enforced by the remediation Lambda during SCALE_UP."
  type        = number
  default     = 10
}

variable "allow_agent_invoke_remediation_lambda" {
  description = "Allow the AIRA triage task role to invoke the remediation Lambda on /approve. Set to false once an external Slack/Teams API Gateway owns approval invocation."
  type        = bool
  default     = true
}
