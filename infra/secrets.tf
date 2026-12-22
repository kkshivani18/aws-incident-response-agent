# Secrets Manager for AIRA runtime configuration (Phase 9)
# recovery_window_in_days = 0 ensures `terraform destroy` tears down cleanly.

resource "random_password" "aira_api_key" {
  length  = 32
  special = false
}

resource "aws_secretsmanager_secret" "aira_runtime" {
  name                    = "aira-runtime-config-${var.environment}"
  description             = "Runtime configuration, API key, and model IDs for AIRA ECS tasks."
  recovery_window_in_days = 0

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_secretsmanager_secret_version" "aira_runtime" {
  secret_id = aws_secretsmanager_secret.aira_runtime.id
  secret_string = jsonencode({
    NOVA_SONIC_PRO_MODEL_ID = "amazon.nova-pro-v1:0"
    TITAN_MODEL_ID          = "amazon.titan-embed-text-v2:0"
    S3_RUNBOOKS_BUCKET      = var.bucket_name
    AIRA_API_KEY            = random_password.aira_api_key.result
  })
}
