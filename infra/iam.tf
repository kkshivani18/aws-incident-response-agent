# Scoped Read-Only Triage IAM Role + Isolated Approval-Gated Remediation Role

data "aws_caller_identity" "current" {}

# Default Triage & Investigation Role
resource "aws_iam_role" "agent_triage_readonly" {
  name = "aira-agent-triage-readonly-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = [
            "ecs-tasks.amazonaws.com",
            "lambda.amazonaws.com"
          ]
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    Security    = "least-privilege-readonly"
    ManagedBy   = "Terraform"
  }
}

resource "aws_iam_policy" "agent_triage_readonly" {
  name        = "aira-agent-triage-readonly-policy-${var.environment}"
  description = "Least-privilege read-only observability, S3 runbook read, and Bedrock inference policy for AIRA triage."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadOnlyCloudWatchLogsAndMetrics"
        Effect = "Allow"
        Action = [
          "logs:FilterLogEvents",
          "logs:GetLogEvents",
          "logs:DescribeLogStreams",
          "cloudwatch:GetMetricData",
          "cloudwatch:GetMetricStatistics",
          "cloudwatch:DescribeAlarms"
        ]
        Resource = "*"
      },
      {
        Sid    = "ReadOnlyECSDeployInspection"
        Effect = "Allow"
        Action = [
          "ecs:DescribeServices",
          "ecs:DescribeTaskDefinition",
          "ecs:DescribeTasks",
          "ecs:ListTasks"
        ]
        Resource = "*"
      },
      {
        Sid    = "ReadOnlyRunbooksS3"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.runbooks.arn,
          "${aws_s3_bucket.runbooks.arn}/*"
        ]
      },
      {
        Sid    = "BedrockModelInference"
        Effect = "Allow"
        Action = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream"
        ]
        Resource = [
          "arn:aws:bedrock:${var.aws_region}::foundation-model/amazon.nova-lite-v1:0",
          "arn:aws:bedrock:${var.aws_region}::foundation-model/amazon.nova-pro-v1:0",
          "arn:aws:bedrock:${var.aws_region}::foundation-model/amazon.titan-embed-text-v2:0"
        ]
      },
      {
        Sid    = "IncidentStateDynamoDB"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem"
        ]
        Resource = aws_dynamodb_table.incidents.arn
      },
      {
        Sid    = "ExplicitDenyMutatingAndIAMActions"
        Effect = "Deny"
        Action = [
          "ecs:UpdateService",
          "ecs:RegisterTaskDefinition",
          "ecs:StopTask",
          "ecs:Delete*",
          "iam:*"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "agent_triage_readonly" {
  role       = aws_iam_role.agent_triage_readonly.name
  policy_arn = aws_iam_policy.agent_triage_readonly.arn
}

# Isolated Approval-Gated Remediation Role (Lambda-only, tag-scoped ABAC)
locals {
  ecs_cluster_scope     = var.target_cluster_name != "" ? var.target_cluster_name : "*"
  ecs_service_scope_arn = "arn:aws:ecs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:service/${local.ecs_cluster_scope}/*"
}

resource "aws_iam_role" "agent_remediation_gated" {
  name = "aira-agent-remediation-gated-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    Security    = "approval-gated-remediation"
    ManagedBy   = "Terraform"
  }
}

resource "aws_iam_policy" "agent_remediation_gated" {
  name        = "aira-agent-remediation-gated-policy-${var.environment}"
  description = "Tag-scoped ECS remediation policy isolated to the approval-gated remediation Lambda."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadTargetECSServiceAndTags"
        Effect = "Allow"
        Action = [
          "ecs:DescribeServices",
          "ecs:ListTagsForResource"
        ]
        Resource = local.ecs_service_scope_arn
      },
      {
        Sid    = "TagScopedECSRemediation"
        Effect = "Allow"
        Action = [
          "ecs:UpdateService"
        ]
        Resource = local.ecs_service_scope_arn
        Condition = {
          StringEquals = {
            "aws:ResourceTag/${var.managed_tag_key}" = var.managed_tag_value
          }
        }
      },
      {
        Sid    = "RemediationLambdaCloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.remediation_lambda.arn}:*"
      },
      {
        Sid    = "DenyIAMEscalation"
        Effect = "Deny"
        Action = [
          "iam:*",
          "ecs:DeleteCluster",
          "ecs:DeleteService"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "agent_remediation_gated" {
  role       = aws_iam_role.agent_remediation_gated.name
  policy_arn = aws_iam_policy.agent_remediation_gated.arn
}

# Optional narrow invoke permission while /approve lives inside the AIRA API.
# Set var.allow_agent_invoke_remediation_lambda = false once external Slack/Teams API Gateway owns invocation.

resource "aws_iam_policy" "agent_invoke_remediation_lambda" {
  count       = var.allow_agent_invoke_remediation_lambda ? 1 : 0
  name        = "aira-agent-invoke-remediation-lambda-${var.environment}"
  description = "Allows AIRA API to invoke only the isolated remediation Lambda (no direct ECS write access)."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "InvokeOnlyRemediationLambda"
        Effect = "Allow"
        Action = [
          "lambda:InvokeFunction"
        ]
        Resource = aws_lambda_function.remediation.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "agent_invoke_remediation_lambda" {
  count      = var.allow_agent_invoke_remediation_lambda ? 1 : 0
  role       = aws_iam_role.agent_triage_readonly.name
  policy_arn = aws_iam_policy.agent_invoke_remediation_lambda[0].arn
}

# Dedicated ECS Task Execution Role (ECR pull, CloudWatch Logs push, Secrets injection)
# Strictly separated from the container's runtime `task_role_arn` (agent_triage_readonly).
resource "aws_iam_role" "ecs_task_execution" {
  name = "aira-ecs-task-execution-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    Security    = "ecs-task-execution"
    ManagedBy   = "Terraform"
  }
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution_managed" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_policy" "ecs_task_execution_secrets" {
  name        = "aira-ecs-task-execution-secrets-${var.environment}"
  description = "Allows ECS agent to inject AIRA runtime secrets from Secrets Manager at container startup."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadAIRARuntimeSecret"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue"
        ]
        Resource = aws_secretsmanager_secret.aira_runtime.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution_secrets" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = aws_iam_policy.ecs_task_execution_secrets.arn
}
