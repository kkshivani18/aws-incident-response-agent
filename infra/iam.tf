# Scoped Read-Only Triage IAM Role + Isolated Approval-Gated Remediation Role

data "aws_caller_identity" "current" {}

# 1. Default Triage & Investigation Role (Strictly Read-Only + Bedrock Inference)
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

# 2. Isolated Approval-Gated Remediation Role (Assumed ONLY after human ApprovalToken)
resource "aws_iam_role" "agent_remediation_gated" {
  name = "aira-agent-remediation-gated-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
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
  description = "Scoped ECS service remediation policy isolated from the default triage role."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ScopedAllowListedECSRemediation"
        Effect = "Allow"
        Action = [
          "ecs:DescribeServices",
          "ecs:UpdateService"
        ]
        Resource = "arn:aws:ecs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:service/*"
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
