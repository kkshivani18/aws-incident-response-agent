# Basic CloudWatch observability & self-health alarms for AIRA

resource "aws_cloudwatch_log_metric_filter" "aira_api_5xx" {
  name           = "aira-api-5xx-${var.environment}"
  pattern        = "{ $.service = \"aira-agent\" && $.event = \"http_request\" && $.status_code >= 500 }"
  log_group_name = aws_cloudwatch_log_group.aira_agent.name

  metric_transformation {
    name      = "API5xxCount"
    namespace = "AIRA/${var.environment}"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "aira_api_5xx" {
  alarm_name          = "aira-api-5xx-${var.environment}"
  alarm_description   = "Triggers when AIRA API returns 3 or more HTTP 5xx responses within 5 minutes."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "API5xxCount"
  namespace           = "AIRA/${var.environment}"
  period              = 300
  statistic           = "Sum"
  threshold           = 3
  treat_missing_data  = "notBreaching"

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_cloudwatch_metric_alarm" "remediation_lambda_errors" {
  alarm_name          = "aira-remediation-lambda-errors-${var.environment}"
  alarm_description   = "Triggers if the approval-gated remediation Lambda reports any execution errors."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.remediation.function_name
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_cloudwatch_metric_alarm" "alarm_ingest_errors" {
  alarm_name          = "aira-alarm-ingest-errors-${var.environment}"
  alarm_description   = "Triggers if the EventBridge alarm ingest Lambda reports any execution errors."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.alarm_ingest.function_name
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}
