# Generic EventBridge -> CloudWatch Alarm ingest pipeline for AIRA
# Captures CloudWatch Alarm state changes (ALARM) dynamically without hardcoding services.

data "archive_file" "alarm_ingest_lambda" {
  type        = "zip"
  source_file = "${path.module}/../app/alarm_ingest_lambda.py"
  output_path = "${path.module}/.build/alarm_ingest_lambda.zip"
}

resource "aws_cloudwatch_log_group" "alarm_ingest" {
  name              = "/aws/lambda/aira-alarm-ingest-${var.environment}"
  retention_in_days = 7

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_iam_role" "alarm_ingest" {
  name = "aira-alarm-ingest-${var.environment}"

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
    Security    = "least-privilege-ingest"
    ManagedBy   = "Terraform"
  }
}

resource "aws_iam_policy" "alarm_ingest" {
  name        = "aira-alarm-ingest-policy-${var.environment}"
  description = "Minimal logging-only policy for the AIRA EventBridge alarm ingest Lambda."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AlarmIngestCloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.alarm_ingest.arn}:*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "alarm_ingest" {
  role       = aws_iam_role.alarm_ingest.name
  policy_arn = aws_iam_policy.alarm_ingest.arn
}

resource "aws_lambda_function" "alarm_ingest" {
  function_name    = "aira-alarm-ingest-${var.environment}"
  description      = "Forwards CloudWatch Alarm ALARM events from EventBridge to AIRA POST /triage."
  role             = aws_iam_role.alarm_ingest.arn
  handler          = "alarm_ingest_lambda.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.alarm_ingest_lambda.output_path
  source_code_hash = data.archive_file.alarm_ingest_lambda.output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = {
      AIRA_TRIAGE_URL        = var.aira_triage_url
      AIRA_API_KEY           = random_password.aira_api_key.result
      ALLOWED_NAMESPACES     = join(",", var.monitored_namespaces)
      TARGET_ECS_CLUSTER     = var.target_cluster_name
      TRIAGE_TIMEOUT_SECONDS = "25"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.alarm_ingest,
    aws_iam_role_policy_attachment.alarm_ingest,
  ]

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_cloudwatch_event_rule" "cloudwatch_alarm" {
  name        = "aira-cloudwatch-alarm-${var.environment}"
  description = "Triggers AIRA triage whenever a monitored CloudWatch Alarm enters ALARM state."

  event_pattern = jsonencode(merge(
    {
      source      = ["aws.cloudwatch"]
      detail-type = ["CloudWatch Alarm State Change"]
      detail = merge(
        {
          state = {
            value = ["ALARM"]
          }
        },
        var.alarm_name_prefix != "" ? {
          alarmName = [{ prefix = var.alarm_name_prefix }]
        } : {}
      )
    }
  ))

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_cloudwatch_event_target" "alarm_ingest" {
  rule      = aws_cloudwatch_event_rule.cloudwatch_alarm.name
  target_id = "aira-alarm-ingest"
  arn       = aws_lambda_function.alarm_ingest.arn
}

resource "aws_lambda_permission" "eventbridge_invoke_alarm_ingest" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alarm_ingest.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudwatch_alarm.arn
}
