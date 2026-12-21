# Dedicated approval-gated remediation Lambda

data "archive_file" "remediation_lambda" {
  type        = "zip"
  source_file = "${path.module}/../app/remediation_lambda.py"
  output_path = "${path.module}/.build/remediation_lambda.zip"
}

resource "aws_cloudwatch_log_group" "remediation_lambda" {
  name              = "/aws/lambda/aira-remediation-${var.environment}"
  retention_in_days = 7

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_lambda_function" "remediation" {
  function_name    = "aira-remediation-${var.environment}"
  description      = "Approval-gated, tag-scoped ECS remediation executor for AIRA."
  role             = aws_iam_role.agent_remediation_gated.arn
  handler          = "remediation_lambda.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.remediation_lambda.output_path
  source_code_hash = data.archive_file.remediation_lambda.output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = {
      TARGET_ECS_CLUSTER   = var.target_cluster_name
      ALLOWED_ECS_CLUSTERS = var.target_cluster_name
      APPROVED_SERVICES    = join(",", var.approved_services)
      MANAGED_TAG_KEY      = var.managed_tag_key
      MANAGED_TAG_VALUE    = var.managed_tag_value
      MIN_SCALE_COUNT      = "1"
      MAX_SCALE_COUNT      = tostring(var.max_scale_count)
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.remediation_lambda,
    aws_iam_role_policy_attachment.agent_remediation_gated,
  ]

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    Security    = "approval-gated-remediation"
    ManagedBy   = "Terraform"
  }
}
